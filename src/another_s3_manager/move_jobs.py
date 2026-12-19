"""Bounded, process-local copy-before-delete jobs for a single bucket and role."""

import hashlib
import json
import secrets
import threading
import time
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from contextlib import nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Literal

from boto3.s3.transfer import TransferConfig
from botocore.exceptions import ClientError
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from another_s3_manager import access as access_service
from another_s3_manager import config, s3_client, storage
from another_s3_manager.access import AccessDenied
from another_s3_manager.errors import MoveError, safe_move_error, safe_storage_logging
from another_s3_manager.metrics import move_jobs_total, s3_objects_total, safe_role_label
from another_s3_manager.move_reservations import acquire, release, reserve

MULTIPART_THRESHOLD = 5 * 1024**3
_active_job = ContextVar("active_move_job", default=None)
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="move-job")


class MoveItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    path: str
    kind: Literal["file", "folder"]
    new_name: str | None = None

    @field_validator("path")
    @classmethod
    def exact_key(cls, value):
        return storage.exact_key(value)

    @field_validator("new_name")
    @classmethod
    def new_name_valid(cls, value):
        return storage.new_name(value) if value is not None else None


class MoveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    items: tuple[MoveItem, ...] | list[MoveItem] = Field(min_length=1, max_length=1000)
    destination: str

    @field_validator("destination")
    @classmethod
    def destination_valid(cls, value):
        storage.reject_dot_dot(value)
        return storage.exact_key(value, allow_root=True)

    @model_validator(mode="after")
    def names_only_for_single(self):
        if len(self.items) > 1 and any(item.new_name is not None for item in self.items):
            raise ValueError("INVALID_NAME")
        object.__setattr__(self, "items", tuple(self.items))
        return self


_ACCESS_ERROR_CODES = {
    **{code: "ACCESS_DENIED" for code in access_service.CURRENT_ACCOUNT_DENIALS},
    "role_required": "ACCESS_DENIED",
    "role_not_allowed": "ACCESS_DENIED",
    "role_not_found": "ROLE_NOT_FOUND",
    "bucket_not_allowed": "ACCESS_DENIED",
    "deletion_disabled": "DELETION_DISABLED",
    "DELETION_DISABLED": "DELETION_DISABLED",
    "DELETION_DISABLED_FOR_ROLE": "DELETION_DISABLED_FOR_ROLE",
}


def require_access(user: dict, role: str | None, bucket: str, *, deleting=False, snapshot=None) -> dict | None:
    try:
        role = access_service.require_role_name(role)
    except AccessDenied:
        raise MoveError("ROLE_REQUIRED") from None
    if len(role.encode("utf-8")) > 1024:
        raise MoveError("INVALID_REQUEST")
    try:
        if deleting:
            return s3_client.require_current_destructive(user, role, bucket, snapshot=snapshot)
        cfg = config.load_config(force_reload=True)
        if not any(r.get("name") == role for r in cfg.get("roles", [])):
            raise MoveError("ROLE_NOT_FOUND")
        access_service.require_role(role, user, cfg)
        access_service.require_bucket(role, bucket, user, cfg)
    except AccessDenied as error:
        raise _move_denial(error) from None
    except PermissionError:
        raise MoveError("ACCESS_DENIED", 403) from None


def _move_denial(error: AccessDenied) -> MoveError:
    mapped = MoveError(_ACCESS_ERROR_CODES[error.code], 403)
    if error.code == "DELETION_DISABLED_FOR_ROLE":
        mapped.args = ("Deleting is turned off for this role. Partial copies stay at the destination.",)
    return mapped


def s3_unit(role, operation, callback):
    """One storage step of a job, or of the plan or folder that its caller admitted."""
    token = safe_storage_logging.set(True)
    try:
        job = _active_job.get()

        def checked(client):
            if job is not None:
                recheck(job, client)
            return callback(client)

        if job is None:
            return _unit(role, operation, checked)
        attempt = job.attempt()
        with s3_client.admitted(attempt):
            try:
                return _unit(role, operation, checked)
            except Exception as error:
                if attempt.abandoned_upload and not isinstance(error, (MoveError, config.ConfigInvalid)):
                    # Reduced to its safe form here: later the note about the upload would be lost.
                    raise safe_move_error(error, job.phase) from None
                raise
    finally:
        safe_storage_logging.reset(token)


def _unit(role, operation, callback):
    try:
        return s3_client.execute_with_s3_retry(role, operation, callback)
    except AccessDenied as error:
        # Refused by the check before one of the requests.
        raise _move_denial(error) from None


def head(client, bucket, key):
    try:
        return client.head_object(Bucket=bucket, Key=key)
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") in {"404", "NoSuchKey", "NotFound"}:
            return None
        raise


def name_exists(client, bucket, key):
    # A key and a directory with the same name collide in either direction.
    base = key[:-1] if key.endswith("/") else key
    return head(client, bucket, base) is not None or bool(
        client.list_objects_v2(Bucket=bucket, Prefix=base + "/", MaxKeys=1).get("Contents")
    )


def roots_for(request: MoveRequest) -> tuple[tuple[str, str, str], ...]:
    roots = []
    for item in request.items:
        target = storage.destination_key(request.destination, item.path, item.kind, item.new_name)
        source = storage.folder_prefix(item.path) if item.kind == "folder" else item.path
        if target == source:
            raise MoveError("SAME_LOCATION")
        if item.kind == "folder" and storage.is_same_or_descendant(request.destination, item.path):
            raise MoveError("DESCENDANT")
        roots.append((source, target, item.kind))
    for i, (source, target, kind) in enumerate(roots):
        for j, (other_source, other_target, other_kind) in enumerate(roots):
            if i != j and (
                source == other_source
                or (kind == "folder" and other_source.startswith(source))
                or target.rstrip("/") == other_target.rstrip("/")
                or (kind == "folder" and other_target.startswith(target))
            ):
                raise MoveError("PLAN_CONFLICT", 409)
            if target == other_source or (other_kind == "folder" and target.startswith(other_source)):
                raise MoveError("PLAN_CONFLICT", 409)
    return tuple(roots)


def reservation_paths(role, bucket, request):
    paths = [(role, bucket, key) for source, target, _ in roots_for(request) for key in (source, target)]
    # Parent markers are writes too; reserve those parents while the move runs.
    for item in request.items:
        parent = item.path.rpartition("/")[0]
        if parent:
            paths.append((role, bucket, parent + "/"))
    return paths


@dataclass(frozen=True)
class Entry:
    source: str
    destination: str
    etag: str
    size: int
    last_modified: object


@dataclass(frozen=True)
class Plan:
    entries: tuple[Entry, ...]
    roots: tuple[tuple[str, str, str], ...]
    parents: tuple[str, ...]
    # The role's storage target the plan was listed on: a confirmation given for one
    # storage must never start a move on another one with an identical listing.
    storage_fingerprint: str = ""

    def fingerprint(self, role, bucket, request):
        payload = [
            role,
            bucket,
            request.model_dump(),
            self.storage_fingerprint,
            sorted((entry.source, entry.destination, entry.size, entry.etag) for entry in self.entries),
        ]
        return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()

    def summary(self):
        return {
            "objects": len(self.entries),
            "bytes": sum(e.size for e in self.entries),
            "largest": max((e.size for e in self.entries), default=0),
            "conflicts": [],
            "blocked_reason": None,
        }


def enumerate_sources(role, bucket, roots, *, allow_missing=False):
    limit = config.resolve_move_max_objects()

    def enumerate_all(client):
        found = {}
        for source, target, kind in roots:
            if kind == "folder":
                pages = client.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=source)

                def page_objects(pages):
                    for page in pages:
                        if page.get("IsTruncated") and not page.get("NextContinuationToken"):
                            raise MoveError("LISTING_INCOMPLETE", 502)
                        yield from page.get("Contents", [])

                objects = page_objects(pages)
            else:
                metadata = head(client, bucket, source)
                if metadata is None:
                    if allow_missing:
                        continue
                    raise MoveError("NoSuchKey", 404, key=source)
                objects = iter(
                    [
                        {
                            "Key": source,
                            "ETag": metadata["ETag"],
                            "Size": metadata["ContentLength"],
                            "LastModified": metadata.get("LastModified"),
                        }
                    ]
                )
            had_object = False
            for obj in objects:
                had_object = True
                key = storage.exact_key(obj["Key"])
                dest = storage.exact_key(target + key[len(source) :])
                found[key] = Entry(key, dest, obj["ETag"], obj["Size"], obj.get("LastModified"))
                if len(found) > limit:
                    raise MoveError("TOO_MANY_OBJECTS", objects=len(found))
            if not had_object and not allow_missing:
                raise MoveError("NoSuchKey", 404, key=source)
        return tuple(found.values())

    return s3_unit(role, "list", enumerate_all)


def build_plan(user, role, bucket, request):
    cfg = require_access(user, role, bucket, deleting=True)
    storage_fingerprint = s3_client.role_storage_fingerprint(role, cfg)
    roots = roots_for(request)
    with s3_client.admitted(s3_client.Attempt(role, user, (bucket,), storage_fingerprint)):
        entries = enumerate_sources(role, bucket, roots)
    sources = {e.source for e in entries}
    destinations = set()
    for entry in entries:
        if entry.destination in sources or entry.destination in destinations:
            raise MoveError("PLAN_CONFLICT", 409)
        destinations.add(entry.destination)
    for destination in destinations:
        parts = destination.split("/")
        for index in range(1, len(parts)):
            if "/".join(parts[:index]) in destinations:
                raise MoveError("PLAN_CONFLICT", 409)
    with s3_client.admitted(s3_client.Attempt(role, user, (bucket,), storage_fingerprint)):
        for _, target, _ in roots:
            if s3_unit(role, "head", lambda client: name_exists(client, bucket, target)):
                raise MoveError("CONFLICT", 409)
    parents = tuple(sorted({item.path.rpartition("/")[0] for item in request.items if "/" in item.path}))
    for parent in parents:
        storage.exact_key(parent + "/")
    # The listing must come from one target: a change while enumerating invalidates the plan.
    s3_client.require_storage_target(role, storage_fingerprint, config.load_config(force_reload=True))
    return Plan(entries, roots, parents, storage_fingerprint)


def copy_entry(role, bucket, entry):
    if s3_unit(role, "head", lambda client: head(client, bucket, entry.destination)) is not None:
        raise MoveError("DESTINATION_APPEARED", 409, "copy", entry.source)

    def copy_one(client):
        extra = {}
        if entry.size > MULTIPART_THRESHOLD:
            metadata = client.head_object(Bucket=bucket, Key=entry.source)
            extra = {
                key: metadata[key]
                for key in (
                    "ContentType",
                    "ContentEncoding",
                    "ContentDisposition",
                    "ContentLanguage",
                    "CacheControl",
                    "Expires",
                    "Metadata",
                )
                if key in metadata
            }
            if metadata.get("StorageClass", "STANDARD") != "STANDARD":
                extra["StorageClass"] = metadata["StorageClass"]
        job = _active_job.get()
        # Inside a job every signed copy attempt (CopyObject and the multipart stages,
        # SDK retries included) re-checks access, the deletion gate and the storage target. The
        # verification HEAD below skips the deletion gate, so an existing copy is recorded.
        guard = (
            s3_client.destructive_delete_guard(client, lambda: recheck(job, client))
            if job is not None
            else nullcontext()
        )
        with guard:
            client.copy(
                {"Bucket": bucket, "Key": entry.source},
                bucket,
                entry.destination,
                ExtraArgs=extra,
                # s3transfer uses >=; the exact 5 GiB boundary still fits CopyObject.
                Config=TransferConfig(
                    multipart_threshold=MULTIPART_THRESHOLD + (entry.size == MULTIPART_THRESHOLD), use_threads=False
                ),
            )
        try:
            result = client.head_object(Bucket=bucket, Key=entry.destination)
        except s3_client.REFUSALS:
            if job is not None:
                # Copied, but its ETag may no longer be read: cleanup reports it and leaves it alone.
                with job.lock:
                    job.copied[entry.destination] = None
            raise
        return result["ETag"]

    etag = s3_unit(role, "put", copy_one)
    s3_objects_total.labels(role=safe_role_label(role), bucket=bucket, operation="copy").inc()
    return etag


def owner_identity(user):
    return s3_client.account_identity(user)


@dataclass
class Job:
    id: str
    owner: tuple[int, str]
    role: str
    bucket: str
    operation_id: str
    request_hash: str
    storage_fingerprint: str = ""
    plan: Plan | None = None
    state: str = "running"
    phase: str = "planning"
    done: int = 0
    bytes_done: int = 0
    removed: int = 0
    # Destination -> ETag of the copy; None when access was lost before it could be read.
    copied: dict[str, str | None] = field(default_factory=dict)
    failures: list[dict] = field(default_factory=list)
    failures_total: int = 0
    finished_at: float | None = None
    delete_started: bool = False
    future: Future | None = None
    ready: threading.Event = field(default_factory=threading.Event, repr=False)
    planning_error: MoveError | None = None
    lock: object = field(default_factory=threading.RLock, repr=False)
    cleanup_lock: object = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self):
        if not self.storage_fingerprint:
            self.storage_fingerprint = s3_client.role_storage_fingerprint(
                self.role, config.load_config(force_reload=True)
            )

    def attempt(self):
        """What each S3 request of this job is checked against: its owner, bucket and pinned target."""
        user_id, generation = self.owner[:2]
        owner = {"id": user_id, "auth_generation": generation}
        return s3_client.Attempt(self.role, owner, (self.bucket,), self.storage_fingerprint)

    def fail(self, error, phase, key=None):
        failure = safe_move_error(error, phase, key).detail()
        with self.lock:
            self.failures_total += 1
            if len(self.failures) < 1000:
                self.failures.append(failure)

    def snapshot(self, offset=0):
        with self.lock:
            total = self.plan.summary() if self.plan else {"objects": 0, "bytes": 0}
            return {
                "job_id": self.id,
                "state": self.state,
                "delete_started": self.delete_started,
                "phase": self.phase,
                "done": self.done,
                "total": total["objects"],
                "bytes_done": self.bytes_done,
                "bytes_total": total["bytes"],
                "removed": self.removed,
                "failures": list(self.failures[offset : offset + 100]),
                "failures_total": self.failures_total,
                "failures_stored": len(self.failures),
                "failures_offset": offset,
                "next_failures_offset": offset + 100 if offset + 100 < len(self.failures) else None,
                "result": {"moved": self.removed, "source_kept": total["objects"] - self.removed},
            }


def recheck(job, client=None):
    user, cfg = s3_client.load_destructive_state(job.owner[0])
    if user is None or owner_identity(user) != job.owner:
        raise MoveError("ACCESS_DENIED", 403)
    require_access(user, job.role, job.bucket, deleting=True, snapshot=(user, cfg))
    s3_client.require_storage_target(job.role, job.storage_fingerprint, cfg, client)


def delete_batch(job, keys):
    recheck(job)

    def delete(client):
        recheck(job)
        with s3_client.destructive_delete_guard(client, lambda: recheck(job, client)):
            return s3_client.delete_keys_batch(client, job.bucket, keys)

    succeeded, errors = s3_unit(job.role, "delete", delete)
    for key, code in errors.items():
        job.fail(MoveError(code, 502, job.phase, key), job.phase, key)
    s3_objects_total.labels(role=safe_role_label(job.role), bucket=job.bucket, operation="delete").inc(len(succeeded))
    return succeeded


def copy_job_entry(job, entry):
    token = _active_job.set(job)
    try:
        recheck(job)
        return copy_entry(job.role, job.bucket, entry)
    finally:
        _active_job.reset(token)


def run_job(job):
    token = _active_job.set(job)
    try:
        job.phase = "copy"
        with ThreadPoolExecutor(max_workers=8, thread_name_prefix="move-copy") as pool:
            for index in range(0, len(job.plan.entries), 100):
                try:
                    recheck(job)
                except MoveError as error:
                    job.fail(error, job.phase)
                    job.state = "cancelled_access"
                    return
                batch = job.plan.entries[index : index + 100]
                futures = {pool.submit(copy_job_entry, job, entry): entry for entry in batch}
                failed = False
                access_failed = False
                for future in as_completed(futures):
                    entry = futures[future]
                    try:
                        etag = future.result()
                        with job.lock:
                            job.copied[entry.destination] = etag
                            job.done += 1
                            job.bytes_done += entry.size
                    except Exception as error:
                        failed = True
                        if isinstance(error, MoveError) and error.code == "ACCESS_DENIED":
                            access_failed = True
                            error.key = entry.source
                            error.phase = "copy"
                        job.fail(error, "copy", entry.source)
                if failed:
                    job.state = "cancelled_access" if access_failed else "failed_copy"
                    return
        recheck(job)
        job.phase = "verify"
        current = {
            entry.source: entry for entry in enumerate_sources(job.role, job.bucket, job.plan.roots, allow_missing=True)
        }
        planned = {entry.source: entry for entry in job.plan.entries}
        unchanged = []
        for key, entry in planned.items():
            now = current.get(key)
            if now is None or (now.etag, now.size) != (entry.etag, entry.size):
                job.fail(MoveError("SOURCE_CHANGED", 409, "verify", key), "verify")
            else:
                unchanged.append(key)
        for key in current.keys() - planned.keys():
            job.fail(MoveError("NEW_IN_SOURCE", 409, "verify", key), "verify")
        recheck(job)
        job.phase = "delete"
        delete_failures_before = job.failures_total
        for index in range(0, len(unchanged), 1000):
            recheck(job)
            job.delete_started = True
            job.removed += len(delete_batch(job, unchanged[index : index + 1000]))
        if job.failures_total > delete_failures_before:
            job.state = "failed_delete"
            return
        for parent in job.plan.parents:
            recheck(job)
            try:
                empty = not s3_unit(
                    job.role,
                    "list",
                    lambda client: client.list_objects_v2(Bucket=job.bucket, Prefix=parent + "/", MaxKeys=1),
                ).get("Contents")
                if empty:
                    s3_unit(
                        job.role, "put", lambda client: client.put_object(Bucket=job.bucket, Key=parent + "/", Body=b"")
                    )
            except Exception:
                job.fail(MoveError("parent_marker_failed", 502, "marker", parent + "/"), "marker")
        job.state = "done_with_warnings" if job.failures_total else "done"
    except MoveError as error:
        job.fail(error, job.phase)
        job.state = (
            "cancelled_access"
            if error.code in {"ACCESS_DENIED", "ROLE_NOT_FOUND", "DELETION_DISABLED", "DELETION_DISABLED_FOR_ROLE"}
            else ("failed_delete" if job.delete_started else "failed_copy")
        )
    except Exception as error:
        job.fail(error, job.phase)
        job.state = "failed_delete" if job.delete_started else "failed_copy"
    finally:
        _active_job.reset(token)
        with job.lock:
            job.finished_at = time.monotonic()
        move_jobs_total.labels(outcome=job.state).inc()
        release(job.id)


class MoveRegistry:
    def __init__(self):
        self.lock = threading.RLock()
        self.jobs: dict[str, Job] = {}
        self.preflights: dict[tuple[int, str], deque] = {}

    def _run(self, job):
        run_job(job)
        with self.lock:
            self.prune()

    def prune(self):
        now = time.monotonic()
        finished = sorted((j for j in self.jobs.values() if j.finished_at is not None), key=lambda j: j.finished_at)
        for index, job in enumerate(finished):
            if now - job.finished_at >= 3600 or index < len(finished) - 200:
                self.jobs.pop(job.id, None)
        for owner in list(self.preflights):
            if not self.preflights[owner] or now - self.preflights[owner][-1] >= 60:
                del self.preflights[owner]

    def preflight(self, user, role, bucket, request):
        require_access(user, role, bucket, deleting=True)
        with self.lock:
            self.prune()
            times = self.preflights.setdefault(owner_identity(user), deque())
            now = time.monotonic()
            while times and now - times[0] >= 60:
                times.popleft()
            if len(times) >= 10:
                raise MoveError("PREFLIGHT_LIMIT", 429)
            times.append(now)
        with reserve(secrets.token_urlsafe(), reservation_paths(role, bucket, request)):
            plan = build_plan(user, role, bucket, request)
            return {**plan.summary(), "plan_fingerprint": plan.fingerprint(role, bucket, request)}

    def start(self, user, role, bucket, request, operation_id, plan_fingerprint):
        require_access(user, role, bucket, deleting=True)
        digest = hashlib.sha256(
            json.dumps(
                [role, bucket, request.model_dump(), plan_fingerprint], sort_keys=True, ensure_ascii=False
            ).encode()
        ).hexdigest()
        existing = None
        with self.lock:
            self.prune()
            for job in self.jobs.values():
                if (job.owner, job.operation_id) == (owner_identity(user), operation_id):
                    if job.request_hash != digest:
                        raise MoveError("OPERATION_CONFLICT", 409)
                    existing = job
                    break
            if existing is None:
                running = [j for j in self.jobs.values() if j.state == "running"]
                if len(running) >= 4 or sum(j.owner == owner_identity(user) for j in running) >= 2:
                    raise MoveError("TOO_MANY_JOBS", 429)
                job = Job(secrets.token_urlsafe(), owner_identity(user), role, bucket, operation_id, digest)
                acquire(job.id, reservation_paths(role, bucket, request))
                self.jobs[job.id] = job
        if existing is not None:
            existing.ready.wait()
            if existing.planning_error:
                raise existing.planning_error
            return existing
        try:
            try:
                job.plan = build_plan(user, role, bucket, request)
            except MoveError as error:
                if error.code == "NoSuchKey":
                    raise MoveError("PLAN_CHANGED", 409) from None
                raise
            if job.plan.fingerprint(role, bucket, request) != plan_fingerprint:
                raise MoveError("PLAN_CHANGED", 409)
            # The job may only act on the target the confirmed plan was listed on; every
            # later recheck compares against job.storage_fingerprint.
            if job.plan.storage_fingerprint != job.storage_fingerprint:
                raise MoveError("ROLE_CHANGED", 409)
            job.future = _executor.submit(self._run, job)
            return job
        except Exception as error:
            job.planning_error = safe_move_error(error, "planning")
            with self.lock:
                self.jobs.pop(job.id, None)
            release(job.id)
            raise
        finally:
            job.ready.set()

    def get(self, job_id, user):
        with self.lock:
            self.prune()
            job = self.jobs.get(job_id)
            if job is None or job.owner != owner_identity(user):
                raise MoveError("NOT_FOUND", 404)
        require_access(user, job.role, job.bucket)
        return job

    def cleanup(self, job_id, user):
        job = self.get(job_id, user)
        recheck(job)
        if not job.cleanup_lock.acquire(blocking=False):
            raise MoveError("BUSY", 409)
        job_context = _active_job.set(job)
        try:
            with job.lock:
                if job.state == "running":
                    raise MoveError("BUSY", 409)
                if job.delete_started:
                    raise MoveError("CLEANUP_UNSAFE", 409)
                copied = list(job.copied.items())
            token = secrets.token_urlsafe()
            with reserve(token, [(job.role, job.bucket, key) for key, _ in copied]):
                failures = []
                removed = 0
                stopped_reason = None
                for key, etag in copied:
                    try:
                        recheck(job)
                        metadata = s3_unit(job.role, "head", lambda client: head(client, job.bucket, key))
                        if metadata is None:
                            with job.lock:
                                del job.copied[key]
                            continue
                        if metadata["ETag"] != etag:
                            raise MoveError("CLEANUP_CHANGED", 409, "cleanup", key)

                        def delete(client):
                            recheck(job)
                            with s3_client.destructive_delete_guard(client, lambda: recheck(job, client)):
                                return s3_client.delete_keys_batch(client, job.bucket, [key])

                        deleted, failed = s3_unit(job.role, "delete", delete)
                        if key not in deleted:
                            raise MoveError(failed[key], 502, "cleanup", key)
                        with job.lock:
                            del job.copied[key]
                        removed += 1
                        s3_objects_total.labels(
                            role=safe_role_label(job.role), bucket=job.bucket, operation="delete"
                        ).inc()
                    except Exception as error:
                        access_denied = isinstance(error, MoveError) and error.code in {
                            "ACCESS_DENIED",
                            "ROLE_NOT_FOUND",
                            "ROLE_CHANGED",
                            "DELETION_DISABLED",
                            "DELETION_DISABLED_FOR_ROLE",
                        }
                        if access_denied and not removed:
                            raise
                        if len(failures) < 1000:
                            if isinstance(error, MoveError) and error.code == "ACCESS_DENIED":
                                error.key = key
                                error.phase = "cleanup"
                            failures.append(safe_move_error(error, "cleanup", key).detail())
                        if access_denied:
                            stopped_reason = error.code
                            break
                with job.lock:
                    remaining = len(job.copied)
                return {
                    "removed": removed,
                    "failures": failures,
                    "remaining": remaining,
                    "stopped_reason": stopped_reason,
                }
        finally:
            _active_job.reset(job_context)
            job.cleanup_lock.release()


registry = MoveRegistry()
