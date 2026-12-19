"""Every S3 request of an operation is checked against the account, role, bucket and target (ASM-14).

Real boto3 clients over a scripted transport: no network, and each change happens at one exact
request. Both authorities, `config.json` and the stored configuration.
"""

import io
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from functools import partial
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.config import Config
from fastapi import HTTPException
from sqlalchemy import event
from sqlalchemy.exc import SQLAlchemyError

from another_s3_manager import access, config, main, mcp_server, s3_client, users
from another_s3_manager import move_jobs as moves
from another_s3_manager.configuration import document, protection, service
from another_s3_manager.database import get_engine
from another_s3_manager.errors import MoveError, RoleUnavailableError, S3OperationError
from another_s3_manager.mcp_errors import McpError
from tests.configuration.stored_config import DatabaseStore, FileStore, rows, write_rows

TEAM = {"name": "Team", "type": "default", "region": "eu-west-1", "allowed_buckets": ["bucket", "other"]}
KEYED = {**TEAM, "type": "credentials", "access_key_id": "AKIA" + "A" * 16, "secret_access_key": "example-old"}
# A client built for a replaced secret sends its probe before the operation it was built for.
PROBED = ["example-new"] * 2
OTHER = {"name": "Other", "type": "default", "region": "eu-west-1", "allowed_buckets": ["bucket"]}
ENTRY = moves.Entry("source/file", "dest/file", '"e"', 3, None)
PART = 8 * 1024 * 1024
NOTE = "An unfinished multipart upload was left in the bucket"
ERROR = b"<Error><Code>%s</Code><Message>scripted</Message></Error>"
BODIES = {
    "ListBuckets": (
        b"<ListAllMyBucketsResult><Buckets><Bucket><Name>bucket</Name></Bucket><Bucket><Name>private</Name></Bucket>"
        b"</Buckets></ListAllMyBucketsResult>"
    ),
    "CreateMultipartUpload": b"<InitiateMultipartUploadResult><UploadId>u</UploadId></InitiateMultipartUploadResult>",
    "CompleteMultipartUpload": b'<CompleteMultipartUploadResult><ETag>"e"</ETag></CompleteMultipartUploadResult>',
    "CopyObject": b'<CopyObjectResult><ETag>"e"</ETag></CopyObjectResult>',
    "GetObject": b"abc",
}


def operation_of(request):
    parts = urlsplit(request.url)
    query = parse_qs(parts.query, keep_blank_values=True)
    method = request.method
    if "uploads" in query:
        return "CreateMultipartUpload"
    if "uploadId" in query:
        return {"PUT": "UploadPart", "POST": "CompleteMultipartUpload", "DELETE": "AbortMultipartUpload"}[method]
    if method == "GET":
        if parts.path == "/":
            return "ListBuckets"
        return "ListObjectsV2" if "list-type" in query else "GetObject"
    if method == "PUT":
        return "CopyObject" if "x-amz-copy-source" in {name.lower() for name in request.headers} else "PutObject"
    return {"HEAD": "HeadObject", "DELETE": "DeleteObject", "POST": "DeleteObjects"}[method]


class Raw(io.BytesIO):
    def stream(self, amt=None, decode_content=False):
        yield self.read()


class Wire:
    """The storage behind every client: records requests and runs one action at one of them."""

    def __init__(self):
        self.sent = []
        self.signed = []  # the secret behind each request, as its client signs
        self.truncated = 0  # how many listing pages say that more follow
        self.statuses = {}  # (operation, nth) -> (status, error code)
        self.hooks = {}
        self.lock = threading.Lock()

    def at(self, operation, nth, action):
        """Run `action` while request number `nth` of `operation` is answered: it was admitted before."""
        self.hooks[operation, nth] = action

    def send(self, client, request):
        operation = operation_of(request)
        with self.lock:
            self.sent.append(operation)
            self.signed.append(client._request_signer._credentials.secret_key)
            nth = self.sent.count(operation)
            if action := self.hooks.pop((operation, nth), None):
                action()
        status, code = self.statuses.get((operation, nth), (200, None))
        if code:
            return AWSResponse(request.url, status, {}, Raw(ERROR % code.encode()))
        body = BODIES.get(operation, b"")
        headers = {"ETag": '"e"', "Content-Length": str(len(body) or 3)}
        if operation == "ListObjectsV2":
            more = nth <= self.truncated
            body = (
                b"<ListBucketResult><IsTruncated>%s</IsTruncated>%s<Contents><Key>source/%d</Key><Size>1</Size>"
                b'<ETag>"e"</ETag><LastModified>2026-01-01T00:00:00Z</LastModified></Contents></ListBucketResult>'
            ) % (
                b"true" if more else b"false",
                b"<NextContinuationToken>t%d</NextContinuationToken>" % nth if more else b"",
                nth,
            )
        return AWSResponse(request.url, status, headers, Raw(body))


@pytest.fixture(params=["file", "database"])
def store(request, monkeypatch):
    kind = {"file": FileStore, "database": DatabaseStore}[request.param]
    return kind(monkeypatch, {"roles": [TEAM, OTHER]})


@pytest.fixture
def wire(store, monkeypatch):
    wire = Wire()
    wire.built = []
    wire.building = lambda role: None
    with ExitStack() as stack:

        def build(role):
            wire.built.append(role["name"])
            wire.building(role)
            client = stack.enter_context(
                closing(
                    boto3.client(
                        "s3",
                        region_name=role["region"],
                        endpoint_url="http://storage.test",
                        aws_access_key_id=role.get("access_key_id", "test"),
                        aws_secret_access_key=role.get("secret_access_key", "test"),
                        config=Config(
                            retries={"mode": "standard", "total_max_attempts": 3}, s3={"addressing_style": "path"}
                        ),
                    )
                )
            )
            client._endpoint.http_session.send = partial(wire.send, client)
            return client

        monkeypatch.setattr(s3_client, "_create_s3_client_from_role", build)
        monkeypatch.setattr(s3_client, "_clear_boto3_cached_credentials", lambda: None)
        monkeypatch.setattr("botocore.endpoint.time.sleep", lambda _: None)
        yield wire


@pytest.fixture
def alice(store):
    return users.create_user("alice", "hash", allowed_roles=["Team"], must_change_password=False)


@pytest.fixture
def ready(wire, alice):
    """A cached, probed client, so that a test sees its own requests only."""
    s3_client.get_s3_client("Team")
    wire.sent.clear()
    wire.built.clear()
    return wire


def revoke_grant(store):
    users.update_user("alice", allowed_roles=[])


def replace_account(store):
    users.delete_user("alice")
    users.create_user("alice", "hash", allowed_roles=["Team"], must_change_password=False)


def remove_bucket(store):
    store.change(roles=[{**TEAM, "allowed_buckets": ["elsewhere"]}, OTHER])


def move_target(store):
    store.change(roles=[{**TEAM, "region": "us-east-2"}, OTHER])


REVOCATIONS = [
    (revoke_grant, "role_not_allowed"),
    (replace_account, "ACCESS_DENIED"),
    (remove_bucket, "bucket_not_allowed"),
    (move_target, "ROLE_CHANGED"),
]


def refused(code, call, *args, **kwargs):
    with pytest.raises((access.AccessDenied, MoveError)) as error:
        call(*args, **kwargs)
    assert error.value.code == code
    return error.value


def read(user):
    return s3_client.read_object_for_role("Team", "bucket", "file", user)


def upload(user, size=PART + 1):
    s3_client.upload_fileobj_for_role("Team", "bucket", "file", io.BytesIO(b"x" * size), user)


OPERATIONS = {
    "list": lambda user: s3_client.list_objects_for_role("Team", "bucket", "", user),
    "head": lambda user: s3_client.head_object_for_role("Team", "bucket", "file", user),
    "read": read,
    "range": lambda user: s3_client.read_object_range_for_role("Team", "bucket", "file", 0, 1, user),
    "download": lambda user: s3_client.iter_object_for_role("Team", "bucket", "file", user),
    "put": lambda user: s3_client.put_object_for_role("Team", "bucket", "file", b"abc", user),
    "upload": upload,
    "link": lambda user: s3_client.generate_presigned_url_for_role("Team", "bucket", "file", user),
}


# --- Authorization and client selection ---


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("change,code", REVOCATIONS)
def test_a_change_after_authorization_stops_the_first_request(
    store, ready, alice, monkeypatch, operation, change, code
):
    get_client = s3_client.get_s3_client

    def change_first(role):
        client = get_client(role)
        change(store)
        return client

    monkeypatch.setattr(s3_client, "get_s3_client", change_first)
    refused(code, OPERATIONS[operation], alice)
    assert ready.sent == []


def test_a_new_target_is_never_reached_by_an_operation_admitted_for_the_old_one(store, ready, alice, monkeypatch):
    """The role changes before the client is selected: the new client exists, the operation may not use it."""
    get_client = s3_client.get_s3_client

    def change_before(role):
        move_target(store)
        return get_client(role)

    monkeypatch.setattr(s3_client, "get_s3_client", change_before)
    refused("ROLE_CHANGED", read, alice)
    assert ready.sent == [] and ready.built == []


def test_an_unrelated_change_stops_nothing(store, ready, alice):
    ready.truncated = 2
    ready.at("ListObjectsV2", 1, lambda: store.change(max_file_size=2048))
    listing = s3_client.list_objects_recursive_for_role("Team", "bucket", "", alice, max_keys=1500)
    assert len(listing["files"]) == 3


def test_a_client_built_from_replaced_settings_is_not_reused(store, wire, alice):
    wire.building = lambda role: store.change(max_file_size=2048) if len(wire.built) == 1 else None
    late = s3_client.get_s3_client("Team")
    current = s3_client.get_s3_client("Team")
    assert current is not late
    assert s3_client.get_s3_client("Team") is current
    assert wire.built == ["Team", "Team"]


def test_a_client_built_while_clients_are_dropped_is_not_cached(wire, alice):
    wire.building = lambda role: s3_client.clear_s3_clients_cache() if len(wire.built) == 1 else None
    late = s3_client.get_s3_client("Team")
    assert s3_client.get_s3_client("Team") is not late


def test_a_slow_build_blocks_neither_another_role_nor_a_publication(wire, alice):
    with ThreadPoolExecutor(1) as pool:

        def meanwhile(role):
            if role["name"] == "Team":
                pool.submit(s3_client.get_s3_client, "Other").result(timeout=10)
                pool.submit(s3_client.clear_s3_clients_cache).result(timeout=10)

        wire.building = meanwhile
        s3_client.get_s3_client("Team")
    assert wire.built == ["Team", "Other"]


def test_one_build_at_a_time_until_the_last_waiter_is_done(wire, alice):
    """A builds and B waits; clients are dropped, so A's is not cached and B builds. C must wait for B."""
    arrived = threading.Semaphore(0)
    waiting = []

    class Announced:
        def __init__(self, lock):
            self.lock = lock

        def __enter__(self):
            arrived.release()
            self.lock.acquire()

        def __exit__(self, *_):
            self.lock.release()

    with ThreadPoolExecutor(2) as pool:

        def building(_role):
            number = len(wire.built)
            if number > 2:
                return
            if number == 1:
                [build] = s3_client._client_builds.values()
                build.lock = Announced(build.lock)
            waiting.append(pool.submit(s3_client.get_s3_client, "Team"))
            assert arrived.acquire(timeout=10), "the request did not wait for the build in progress"
            if number == 1:
                s3_client.clear_s3_clients_cache()

        wire.building = building
        first = s3_client.get_s3_client("Team")
        second, third = (request.result(timeout=10) for request in waiting)
    assert wire.built == ["Team", "Team"]
    assert second is third and second is not first
    assert s3_client._client_builds == {}


def test_a_revoked_operation_sends_no_probe(store, wire, alice):
    """The client is built inside the operation, and access ends during its first probe."""
    wire.statuses["ListBuckets", 1] = (403, "AccessDenied")
    wire.at("ListBuckets", 1, lambda: revoke_grant(store))
    refused("role_not_allowed", read, alice)
    assert wire.sent == ["ListBuckets"]


# --- Later requests of one operation ---

LISTINGS = {
    "recursive": lambda user: s3_client.list_objects_recursive_for_role("Team", "bucket", "", user, max_keys=1500),
    "client-load": lambda user: s3_client.list_objects_client_load_for_role("Team", "bucket", "", user, 1500),
    "search": lambda user: s3_client.list_objects_client_load_for_role(
        "Team", "bucket", "", user, 1500, name_prefix="s"
    ),
}


@pytest.mark.parametrize("listing", LISTINGS)
@pytest.mark.parametrize("change,code", REVOCATIONS)
def test_each_listing_page_is_checked(store, ready, alice, listing, change, code):
    ready.truncated = 5
    ready.at("ListObjectsV2", 2, lambda: change(store))
    refused(code, LISTINGS[listing], alice)
    assert len(ready.sent) == 2


@pytest.mark.parametrize("page", [1, 2, 3])
def test_both_phases_of_a_summary_are_checked(store, ready, alice, page):
    """Two pages of folder names, then the walk: pages 1 and 2, then 3."""
    ready.truncated = 5
    ready.at("ListObjectsV2", page, lambda: remove_bucket(store))
    refused(
        "bucket_not_allowed",
        s3_client.summarize_bucket_for_role,
        "Team",
        "bucket",
        "",
        alice,
        1000,
        prefix_scan_pages=2,
    )
    assert len(ready.sent) == page


@pytest.mark.parametrize("change,code", REVOCATIONS)
def test_an_sdk_retry_is_checked(store, ready, alice, change, code):
    ready.statuses["GetObject", 1] = (500, "InternalError")
    ready.at("GetObject", 1, lambda: change(store))
    refused(code, read, alice)
    assert ready.sent == ["GetObject"]


@pytest.mark.parametrize("change,code", REVOCATIONS)
def test_a_credential_refresh_is_checked_before_a_client_is_built(store, ready, alice, change, code):
    ready.statuses["GetObject", 1] = (400, "ExpiredToken")
    ready.at("GetObject", 1, lambda: change(store))
    refused(code, read, alice)
    assert ready.sent == ["GetObject"] and ready.built == []


def test_a_response_that_has_begun_is_read_to_its_end(store, ready, alice):
    _, body = s3_client.iter_object_for_role("Team", "bucket", "file", alice)
    revoke_grant(store)
    assert b"".join(body) == b"abc"
    refused("role_not_allowed", s3_client.iter_object_for_role, "Team", "bucket", "file", alice)
    assert ready.sent == ["GetObject"]


# --- One action in several operations ---


@pytest.fixture
def agent(alice, monkeypatch):
    token = SimpleNamespace(is_read_only=False, max_read_bytes=100)
    monkeypatch.setattr(mcp_server, "_get_current_request", object)
    monkeypatch.setattr(mcp_server, "authenticate_mcp_request", AsyncMock(return_value=(token, alice)))


async def test_read_file_reads_from_one_storage(ready, agent):
    assert (await mcp_server.read_file("Team", "bucket", "file.unknown"))["content"] == "abc"
    assert ready.sent == ["HeadObject", "GetObject", "GetObject"]


@pytest.mark.parametrize("last", ["HeadObject", "GetObject"])
async def test_read_file_never_goes_on_at_another_storage(store, ready, agent, last):
    """The role moves after the size check, or after the sample that tells text from binary."""
    ready.at(last, 1, lambda: move_target(store))
    with pytest.raises(McpError) as error:
        await mcp_server.read_file("Team", "bucket", "file.unknown")
    assert error.value.code == "ROLE_CHANGED"
    assert ready.sent[-1] == last and ready.sent.count(last) == 1 and ready.built == []


# --- Writes of an MCP tool ---


def prohibit_writes(store):
    store.change(mcp_disable_writes=True)


AGENT_WRITES = {
    "PutObject": lambda: mcp_server.upload_file("Team", "bucket", "file", "YWJj"),
    "CopyObject": lambda: mcp_server.copy_object("Team", "bucket", "file", "other", "copy"),
    "DeleteObject": lambda: mcp_server.delete_file("Team", "bucket", "source/1"),
    "DeleteObjects": lambda: mcp_server.delete_file("Team", "bucket", "source/"),
}


@pytest.mark.parametrize("operation", AGENT_WRITES)
async def test_an_agent_repeats_no_write_after_writes_are_prohibited(store, ready, agent, operation):
    ready.statuses[operation, 1] = (500, "InternalError")
    ready.at(operation, 1, lambda: prohibit_writes(store))
    with pytest.raises(McpError) as error:
        await AGENT_WRITES[operation]()
    assert error.value.code == "READ_ONLY_SERVER" and "Server config disables MCP writes" in error.value.message
    assert ready.sent.count(operation) == 1


async def test_an_agent_keeps_the_source_after_writes_are_prohibited(store, ready, agent):
    ready.at("CopyObject", 1, lambda: prohibit_writes(store))
    result = await mcp_server.copy_object("Team", "bucket", "file", "other", "copy", delete_source=True)
    assert (result["copied"], result["moved"], result["source_kept_reason"]) == (True, False, "READ_ONLY_SERVER")
    assert result["message"] == "Copied, source kept. Server config disables MCP writes"
    assert "DeleteObject" not in ready.sent


def test_the_prohibition_of_mcp_writes_stops_no_one_else(store, ready, alice):
    ready.at("CreateMultipartUpload", 1, lambda: prohibit_writes(store))
    upload(alice)
    assert ready.sent[-1] == "CompleteMultipartUpload"


# --- The list of all buckets ---


def allow_every_bucket(store):
    store.change(roles=[{**TEAM, "allowed_buckets": None}, OTHER])


def narrow(store):
    store.change(roles=[TEAM, OTHER])


def close(store):
    # In a file without schema_version an empty list is every bucket.
    version = {"schema_version": 2} if isinstance(store, FileStore) else {}
    store.change(**version, roles=[{**TEAM, "allowed_buckets": []}, OTHER])


async def list_in_web(user):
    from another_s3_manager import main

    with pytest.raises(HTTPException) as error:
        await main.list_buckets("Team", user)
    assert error.value.status_code == 409
    return error.value.detail["code"]


async def list_in_mcp(_user):
    with pytest.raises(McpError) as error:
        await mcp_server.list_buckets("Team")
    return error.value.code


@pytest.mark.parametrize("change", [narrow, close])
@pytest.mark.parametrize("moment", ["cached client", "before the probe", "during the probe"])
@pytest.mark.parametrize("listing", [list_in_web, list_in_mcp])
async def test_all_bucket_names_need_a_role_that_still_allows_every_bucket(
    store, wire, alice, agent, monkeypatch, change, moment, listing
):
    allow_every_bucket(store)
    sent = []
    if moment == "cached client":
        get_client = s3_client.get_s3_client
        get_client("Team")
        wire.sent.clear()

        def change_first(role):
            client = get_client(role)
            change(store)
            return client

        monkeypatch.setattr(s3_client, "get_s3_client", change_first)
    elif moment == "before the probe":
        wire.building = lambda role: change(store)
    else:
        wire.at("ListBuckets", 1, lambda: change(store))
        sent = ["ListBuckets"]  # the probe itself, whose answer nobody sees
    assert await listing(alice) == "ROLE_CHANGED"
    assert wire.sent == sent


def test_all_bucket_names_survive_an_unrelated_change(store, wire, alice):
    allow_every_bucket(store)
    wire.at("ListBuckets", 1, lambda: store.change(max_file_size=2048))
    assert s3_client.list_buckets_for_role("Team", alice) == ["bucket", "private"]
    assert wire.sent == ["ListBuckets"] * 2


def test_separate_actions_follow_the_role(store, ready, alice):
    read(alice)
    move_target(store)
    read(alice)
    assert ready.built == ["Team"]


# --- A replaced secret ---

file_only = pytest.mark.parametrize("store", ["file"], indirect=True)


def save_roles(store, *roles):
    """Stored secrets are encrypted by the publisher, so there an administrator saves the roles."""
    if isinstance(store, FileStore):
        return store.change(roles=list(roles))
    boss = users.get_user_by_username("boss") or users.create_user(
        "boss", "hash", is_admin=True, must_change_password=False
    )
    store.authority.publish_web({"roles": list(roles)}, actor=boss, expected_generation=rows()[0][0])


@pytest.fixture
def keyed(store, ready):
    save_roles(store, KEYED, OTHER)
    s3_client.get_s3_client("Team")
    ready.sent.clear()
    ready.signed.clear()
    ready.built.clear()
    return ready


def replace_secret(store):
    save_roles(store, {**KEYED, "secret_access_key": "example-new"}, OTHER)


def test_a_replaced_secret_stops_the_running_operation_only(store, keyed, alice):
    keyed.truncated = 5
    keyed.at("ListObjectsV2", 2, lambda: replace_secret(store))
    error = refused("ROLE_CHANGED", LISTINGS["recursive"], alice)
    assert len(keyed.sent) == 2 and keyed.built == []
    assert "example-" not in str(error)
    read(alice)
    assert keyed.built == ["Team"]
    assert keyed.signed == ["example-old", "example-old", *PROBED]


@pytest.mark.parametrize("store", ["database"], indirect=True)
def test_a_secret_encrypted_again_stops_nothing(store, keyed, alice):
    def rekey():
        (generation, _), _, text = rows()
        done = protection.rekey(document.parse_stored(text), store.authority._key_ring())
        write_rows(done.document, generation=generation + 1)
        assert rows()[2] != text

    keyed.truncated = 2
    keyed.at("ListObjectsV2", 1, rekey)
    assert len(LISTINGS["recursive"](alice)["files"]) == 3
    assert keyed.signed == ["example-old"] * 3


def move(user):
    return s3_client.move_object_for_role("Team", "bucket", "source/file", "other", "dest/file", user)


@file_only
def test_a_replaced_secret_stops_a_move_before_its_copy(store, keyed, alice):
    keyed.at("HeadObject", 1, lambda: replace_secret(store))
    refused("ROLE_CHANGED", move, alice)
    assert keyed.sent == ["HeadObject"]
    assert move(alice)["moved"] is True
    assert set(keyed.signed[1:]) == {"example-new"}


@file_only
def test_a_replaced_secret_keeps_the_source_of_a_copied_object(store, keyed, alice):
    keyed.at("CopyObject", 1, lambda: replace_secret(store))
    result = move(alice)
    assert (result["copied"], result["moved"], result["source_kept_reason"]) == (True, False, "ROLE_CHANGED")
    assert keyed.sent[-1] == "CopyObject" and "DeleteObject" not in keyed.sent
    read(alice)
    assert keyed.signed[-1] == "example-new"


@file_only
def test_an_action_inside_another_one_keeps_its_connection(store, keyed, alice):
    with s3_client.one_action():
        read(alice)
        replace_secret(store)
        with s3_client.one_action():
            refused("ROLE_CHANGED", read, alice)
        refused("ROLE_CHANGED", read, alice)
    read(alice)
    assert keyed.signed == ["example-old", *PROBED]


@file_only
def test_a_replaced_secret_stops_an_upload_in_parts(store, keyed, alice):
    keyed.at("CreateMultipartUpload", 1, lambda: replace_secret(store))
    error = refused("ROLE_CHANGED", upload, alice)
    assert keyed.sent == ["CreateMultipartUpload"] and NOTE in str(error)


@file_only
def test_a_replaced_secret_stops_the_retry_of_a_delete(store, keyed, alice):
    keyed.statuses["DeleteObject", 1] = (500, "InternalError")
    keyed.at("DeleteObject", 1, lambda: replace_secret(store))
    refused("ROLE_CHANGED", s3_client.delete_exact_key_for_role, "Team", "bucket", "file", alice)
    assert keyed.sent.count("DeleteObject") == 1


@file_only
def test_changes_that_do_not_touch_the_connection_stop_nothing(store, keyed, alice):
    keyed.truncated = 2
    edited = {**KEYED, "description": "renamed", "allowed_buckets": ["bucket"], "allow_delete": False}
    keyed.at("ListObjectsV2", 1, lambda: store.change(roles=[edited, {**OTHER, "region": "us-east-2"}]))
    assert len(LISTINGS["recursive"](alice)["files"]) == 3


@file_only
def test_the_next_move_unit_uses_the_new_secret(store, keyed, alice):
    job = moves.Job("job", moves.owner_identity(alice), "Team", "bucket", "op", "hash")
    token = moves._active_job.set(job)
    try:
        for unit in (1, 2):
            assert moves.s3_unit("Team", "head", lambda client: moves.head(client, "bucket", "file")) is not None
            if unit == 1:
                replace_secret(store)
    finally:
        moves._active_job.reset(token)
    assert keyed.built == ["Team"]
    assert keyed.signed == ["example-old", *PROBED]


@file_only
def test_an_attempt_never_shows_the_secret(keyed, alice):
    assert "example-" not in repr(s3_client.admit("Team", alice, "bucket"))


# --- Multipart uploads ---


def test_an_upload_in_parts_completes(ready, alice):
    upload(alice)
    assert ready.sent == ["CreateMultipartUpload", "UploadPart", "UploadPart", "CompleteMultipartUpload"]


@pytest.mark.parametrize("change,code", REVOCATIONS)
def test_no_part_is_sent_after_a_revocation(store, ready, alice, change, code):
    ready.at("CreateMultipartUpload", 1, lambda: change(store))
    error = refused(code, upload, alice)
    assert ready.sent == ["CreateMultipartUpload"]
    assert NOTE in str(error)


def test_an_upload_is_not_completed_after_a_revocation(store, ready, alice, caplog):
    ready.at("UploadPart", 2, lambda: remove_bucket(store))
    error = refused("bucket_not_allowed", upload, alice)
    assert ready.sent == ["CreateMultipartUpload", "UploadPart", "UploadPart"]
    assert NOTE in str(error)
    assert "its removal was refused. role=Team bucket=bucket" in caplog.text


def withdraw(store):
    """The configuration can't be used any more: the managed file is broken, or the stored one unreadable."""
    if isinstance(store, FileStore):
        config.CONFIG_FILE.write_text("{broken", encoding="utf-8")
    else:
        write_rows("{broken", generation=store.generation + 1)


async def test_a_configuration_outage_says_what_stayed(store, ready, alice):
    """The client reads the code and the text of the outage, and that parts are left."""
    ready.at("CreateMultipartUpload", 1, lambda: withdraw(store))
    with pytest.raises(config.ConfigInvalid) as error:
        upload(alice)
    assert ready.sent == ["CreateMultipartUpload"]
    code = "CONFIG_INVALID" if isinstance(store, FileStore) else "CONFIG_UNAVAILABLE"
    web = json.loads((await main.config_invalid_handler(None, error.value)).body)["detail"]
    tool = mcp_server._unexpected_tool_error("upload_file", error.value)
    assert (web["code"], web["message"]) == (tool.code, tool.message)
    assert tool.code == code and tool.message.startswith("Configuration is") and NOTE in tool.message


def test_a_failed_upload_that_may_be_aborted_leaves_no_note(ready, alice):
    ready.statuses["UploadPart", 1] = (403, "AccessDenied")
    with pytest.raises(Exception) as error:
        upload(alice)
    assert "AbortMultipartUpload" in ready.sent and NOTE not in str(error.value)


def test_an_s3_failure_whose_abort_is_refused_says_what_stayed(store, ready, alice):
    """The upload failed in S3, and access ended before the cleanup: S3's answer, plus what is left."""
    ready.statuses["CompleteMultipartUpload", 1] = (400, "InvalidPart")
    ready.at("CompleteMultipartUpload", 1, lambda: remove_bucket(store))
    with pytest.raises(S3OperationError) as error:
        upload(alice)
    assert error.value.code == "InvalidPart" and NOTE in str(error.value)
    assert "AbortMultipartUpload" not in ready.sent


# --- Moves ---


@pytest.fixture
def job(ready, alice):
    job = moves.Job("job", moves.owner_identity(alice), "Team", "bucket", "op", "hash")
    token = moves._active_job.set(job)
    yield job
    moves._active_job.reset(token)


def test_a_plan_checks_each_listing_page(store, ready, alice):
    ready.truncated = 5
    ready.at("ListObjectsV2", 1, lambda: revoke_grant(store))
    request = moves.MoveRequest(items=[{"path": "source", "kind": "folder"}], destination="dest")
    refused("ACCESS_DENIED", moves.build_plan, alice, "Team", "bucket", request)
    assert ready.sent == ["ListObjectsV2"]


@pytest.mark.parametrize(
    "change,code",
    [(revoke_grant, "ACCESS_DENIED"), (remove_bucket, "ACCESS_DENIED"), (move_target, "ROLE_CHANGED")],
)
def test_a_copy_that_can_not_be_verified_is_recorded_without_an_etag(store, ready, job, change, code):
    ready.statuses["HeadObject", 1] = (404, "NoSuchKey")
    ready.at("CopyObject", 1, lambda: change(store))
    refused(code, moves.copy_entry, "Team", "bucket", ENTRY)
    assert ready.sent[-1] == "CopyObject"
    assert job.copied == {"dest/file": None}


def test_a_move_reports_the_parts_that_an_outage_left(store, ready, job, monkeypatch):
    monkeypatch.setattr(moves, "MULTIPART_THRESHOLD", 2)
    ready.statuses["HeadObject", 1] = (404, "NoSuchKey")
    ready.at("CreateMultipartUpload", 1, lambda: withdraw(store))
    with pytest.raises(MoveError) as error:
        moves.copy_entry("Team", "bucket", ENTRY)
    assert NOTE in str(error.value) and "AbortMultipartUpload" not in ready.sent


def test_a_copy_is_still_verified_after_deletion_was_turned_off(store, ready, job):
    ready.statuses["HeadObject", 1] = (404, "NoSuchKey")
    ready.at("CopyObject", 1, lambda: store.change(disable_deletion=True))
    assert moves.copy_entry("Team", "bucket", ENTRY) == '"e"'
    assert ready.sent[-1] == "HeadObject"


def test_cleanup_never_deletes_a_copy_that_was_not_verified(ready, job, alice, monkeypatch):
    job.state = "failed"
    job.copied = {"dest/file": None}
    monkeypatch.setitem(moves.registry.jobs, job.id, job)
    result = moves.registry.cleanup(job.id, alice)
    assert (result["removed"], result["remaining"]) == (0, 1)
    assert result["failures"][0]["code"] == "CLEANUP_CHANGED"
    assert ready.sent == ["HeadObject"]


def test_cleanup_stops_when_access_ends(store, ready, job, alice, monkeypatch):
    job.state = "failed"
    job.copied = {"dest/file": '"e"', "dest/next": '"e"'}
    monkeypatch.setitem(moves.registry.jobs, job.id, job)
    ready.at("HeadObject", 1, lambda: revoke_grant(store))
    refused("ACCESS_DENIED", moves.registry.cleanup, job.id, alice)
    assert ready.sent == ["HeadObject"] and len(job.copied) == 2


# --- A stored role that can't be used ---


def test_an_unusable_role_refuses_only_itself(monkeypatch):
    store = DatabaseStore(monkeypatch, {"roles": [TEAM, OTHER]})
    user = users.create_user("alice", "hash", allowed_roles=["Team", "Other"], must_change_password=False)
    attempt = s3_client.admit("Team", user, "bucket")
    # Stored without its secret.
    store.change(roles=[{"name": "Team", "type": "credentials", "access_key_id": "AKIA" + "A" * 16}, OTHER])
    code = config.load_config(force_reload=True).unavailable_roles["Team"][0]
    for call in (
        attempt.check,
        lambda: s3_client.admit("Team", user, "bucket"),
        lambda: s3_client.get_s3_client("Team"),
    ):
        with pytest.raises(RoleUnavailableError) as error:
            call()
        assert (error.value.code, error.value.http_status) == (code, 503)
    s3_client.admit("Other", user, "bucket").check()


def test_a_configuration_that_can_not_be_read_stops_the_next_request(monkeypatch):
    DatabaseStore(monkeypatch, {"roles": [TEAM, OTHER]})
    user = users.create_user("alice", "hash", allowed_roles=["Team"], must_change_password=False)
    with config.operation():
        attempt = s3_client.admit("Team", user, "bucket")
        attempt.check()

        def unreadable(session):
            raise SQLAlchemyError("unreadable")

        monkeypatch.setattr(service, "_read_generation", unreadable)
        with pytest.raises(config.ConfigInvalid):
            attempt.check()


def test_a_check_costs_one_small_read_of_each_source(store, alice, job, monkeypatch):
    """Counted, not timed: a large move runs these checks several times for each object."""
    users.update_user("alice", allowed_roles=["Team", "Other"])
    attempt = s3_client.admit("Team", alice, "bucket")
    statements = []

    def record(conn, cursor, statement, *args):
        statements.append(statement)

    def expensive(*args, **kwargs):
        raise AssertionError("the configuration was reloaded or copied")

    database = isinstance(store, DatabaseStore)
    engine = get_engine()
    event.listen(engine, "before_cursor_execute", record)
    try:
        with monkeypatch.context() as patch:
            for module in (service, document):
                patch.setattr(module, "deepcopy", expensive)
            patch.setattr(service, "managed_settings", expensive)
            patch.setattr(service.DatabaseConfiguration, "_open", expensive)
            with pytest.raises(AssertionError):
                config.load_config()  # the guards are in place
            for check in (attempt.check, partial(moves.recheck, job)):
                statements.clear()
                check()
                # The account with all its grants, and the stored generation.
                assert len(statements) == (2 if database else 1)
    finally:
        event.remove(engine, "before_cursor_execute", record)


def test_a_shared_configuration_is_not_changed_by_checks_and_copies(store, alice, job):
    before = json.dumps(config.current_config())
    config.load_config()["roles"].clear()
    s3_client.admit("Team", alice, "bucket").check()
    moves.recheck(job)
    assert json.dumps(config.current_config()) == before


def test_an_edit_that_keeps_the_size_and_the_time_is_seen(monkeypatch):
    FileStore(monkeypatch, {"roles": [TEAM, OTHER]})
    user = users.create_user("alice", "hash", allowed_roles=["Team"], must_change_password=False)
    attempt = s3_client.admit("Team", user, "bucket")
    attempt.check()
    path = config.CONFIG_FILE
    times = path.stat()
    path.write_bytes(path.read_bytes().replace(b'"bucket"', b'"basket"'))
    os.utime(path, ns=(times.st_atime_ns, times.st_mtime_ns))
    assert path.stat().st_size == times.st_size
    refused("bucket_not_allowed", attempt.check)


def test_the_check_takes_no_writer_lock(store, alice, monkeypatch):
    from another_s3_manager.access import users as repository

    attempt = s3_client.admit("Team", alice, "bucket")

    def locked():
        raise AssertionError("the writer lock was taken")

    monkeypatch.setattr(repository, "write_scope", locked)
    attempt.check()
