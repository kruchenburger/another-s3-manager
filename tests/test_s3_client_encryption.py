"""SSE reaches every S3 request through the one botocore handler (ASM-85, spec 2.4-2.6).

moto backs the storage; the headers each request carries are captured on the real client
with `request-created.s3.*`, after botocore serialized the parameters (so the SSE-C key is
already base64 with its MD5, exactly as sent).
"""

import base64
import hashlib
import io
import json
import threading

import pytest

from another_s3_manager import move_jobs, s3_client, storage
from another_s3_manager.errors import MoveError

KEY = "0123456789abcdef0123456789abcdef"
KMS_ID = "alias/asm-test-key"
BUCKET = "enc-bucket"

SSE_C = {
    "x-amz-server-side-encryption-customer-algorithm": "AES256",
    "x-amz-server-side-encryption-customer-key": base64.b64encode(KEY.encode()).decode(),
    "x-amz-server-side-encryption-customer-key-md5": base64.b64encode(hashlib.md5(KEY.encode()).digest()).decode(),
}
SSE_C_SOURCE = {
    "x-amz-copy-source-server-side-encryption-customer-algorithm": "AES256",
    "x-amz-copy-source-server-side-encryption-customer-key": SSE_C["x-amz-server-side-encryption-customer-key"],
    "x-amz-copy-source-server-side-encryption-customer-key-md5": SSE_C["x-amz-server-side-encryption-customer-key-md5"],
}
WRITE = {
    "SSE-S3": {"x-amz-server-side-encryption": "AES256"},
    "SSE-KMS": {"x-amz-server-side-encryption": "aws:kms", "x-amz-server-side-encryption-aws-kms-key-id": KMS_ID},
    "SSE-C": SSE_C,
}
ROLE_FIELDS = {
    "SSE-S3": {"sse_type": "SSE-S3"},
    "SSE-KMS": {"sse_type": "SSE-KMS", "sse_kms_key_id": KMS_ID},
    "SSE-C": {"sse_type": "SSE-C", "sse_customer_key_env": "ASM_SSE_KEY_DEFAULT"},
}


def write_role(fields):
    from another_s3_manager import config

    role = {"name": "Default", "type": "default", **fields}
    config.CONFIG_FILE.write_text(json.dumps({"roles": [role]}), encoding="utf-8")
    config.load_config(force_reload=True)


class Capture:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests: list[tuple[str, dict]] = []

    def __call__(self, request, operation_name, **kwargs):
        sse = {k.lower(): v for k, v in request.headers.items() if "server-side-encryption" in k.lower()}
        with self.lock:
            self.requests.append((operation_name, sse))

    def of(self, operation):
        return [headers for name, headers in self.requests if name == operation]

    def clear(self):
        self.requests.clear()


@pytest.fixture
def user():
    from another_s3_manager import users

    return users.load_users()["users"][0]


def _encrypted(moto_s3, monkeypatch, mode):
    monkeypatch.setenv("ASM_SSE_KEY_DEFAULT", KEY)
    write_role(ROLE_FIELDS[mode] if mode else {})
    moto_s3.create_bucket(Bucket=BUCKET)
    capture = Capture()
    s3_client.get_s3_client("Default").meta.events.register("request-created.s3", capture)
    return capture


@pytest.fixture(params=["SSE-S3", "SSE-KMS", "SSE-C"])
def enc(request, moto_s3, monkeypatch):
    return request.param, _encrypted(moto_s3, monkeypatch, request.param)


def reads_expected(mode):
    return SSE_C if mode == "SSE-C" else {}


def test_put_object_for_role(enc, user):
    mode, capture = enc
    s3_client.put_object_for_role("Default", BUCKET, "a.txt", b"hello", user)
    assert capture.of("PutObject") == [WRITE[mode]]


def test_upload_fileobj_small(enc, user):
    mode, capture = enc
    s3_client.upload_fileobj_for_role("Default", BUCKET, "small.bin", io.BytesIO(b"x" * 1024), user, size=1024)
    assert capture.of("PutObject") == [WRITE[mode]]


def test_upload_fileobj_multipart_repeats_key_on_every_part(enc, user):
    mode, capture = enc
    size = 9 * 1024 * 1024
    s3_client.upload_fileobj_for_role("Default", BUCKET, "big.bin", io.BytesIO(b"x" * size), user, size=size)
    assert capture.of("PutObject") == []
    assert capture.of("CreateMultipartUpload") == [WRITE[mode]]
    parts = capture.of("UploadPart")
    assert len(parts) == 2
    assert parts == [reads_expected(mode)] * 2
    assert capture.of("CompleteMultipartUpload") == [reads_expected(mode)]


def test_copy_object_for_role(enc, user):
    mode, capture = enc
    s3_client.put_object_for_role("Default", BUCKET, "src.txt", b"hello", user)
    capture.clear()
    s3_client.copy_object_for_role("Default", BUCKET, "src.txt", BUCKET, "dst.txt", user)
    expected = {**SSE_C, **SSE_C_SOURCE} if mode == "SSE-C" else WRITE[mode]
    assert capture.of("CopyObject") == [expected]
    assert all(headers == reads_expected(mode) for headers in capture.of("HeadObject"))


def test_move_object_for_role(enc, user):
    mode, capture = enc
    s3_client.put_object_for_role("Default", BUCKET, "src.txt", b"hello", user)
    capture.clear()
    s3_client.move_object_for_role("Default", BUCKET, "src.txt", BUCKET, "moved.txt", user)
    expected = {**SSE_C, **SSE_C_SOURCE} if mode == "SSE-C" else WRITE[mode]
    assert capture.of("CopyObject") == [expected]
    assert capture.of("HeadObject") and all(h == reads_expected(mode) for h in capture.of("HeadObject"))
    assert capture.of("DeleteObject") == [{}]


@pytest.mark.parametrize("multipart", [False, True])
def test_move_copy_entry(enc, user, monkeypatch, multipart):
    mode, capture = enc
    body = b"y" * 2048
    s3_client.put_object_for_role("Default", BUCKET, "dir/src", body, user)
    if multipart:
        monkeypatch.setattr(move_jobs, "MULTIPART_THRESHOLD", 1024)
    capture.clear()
    entry = move_jobs.Entry("dir/src", "dir2/src", '"etag"', len(body), None)
    move_jobs.copy_entry("Default", BUCKET, entry)
    if multipart:
        assert capture.of("CopyObject") == []
        assert capture.of("CreateMultipartUpload") == [WRITE[mode]]
        parts = capture.of("UploadPartCopy")
        assert parts and all(p == ({**SSE_C, **SSE_C_SOURCE} if mode == "SSE-C" else {}) for p in parts)
        assert capture.of("CompleteMultipartUpload") == [reads_expected(mode)]
    else:
        assert capture.of("CopyObject") == [{**SSE_C, **SSE_C_SOURCE} if mode == "SSE-C" else WRITE[mode]]
    # The destination check, the source HEAD of a multipart copy and the verification HEAD.
    assert capture.of("HeadObject") and all(h == reads_expected(mode) for h in capture.of("HeadObject"))


def test_create_folder_for_role(enc, user):
    mode, capture = enc
    s3_client.create_folder_for_role("Default", BUCKET, "new-folder", user)
    assert capture.of("PutObject") == [WRITE[mode]]


def test_move_job_parent_marker(enc, user):
    mode, capture = enc
    s3_client.put_object_for_role("Default", BUCKET, "source/file", b"abc", user)
    capture.clear()
    request = move_jobs.MoveRequest(items=[{"path": "source/file", "kind": "file"}], destination="dest")
    plan = move_jobs.build_plan(user, "Default", BUCKET, request)
    job = move_jobs.registry.start(
        user,
        "Default",
        BUCKET,
        request,
        "6f1d1f9e-1d7e-4f5e-9d55-7a5e3c2b1a00",
        plan.fingerprint("Default", BUCKET, request),
    )
    job.future.result(timeout=30)
    move_jobs.registry.jobs.clear()
    assert job.state == "done"
    # The kept parent "source/" marker is a PutObject of its own.
    assert capture.of("PutObject") == [WRITE[mode]]


def test_reads_carry_the_key_only_for_sse_c(enc, user):
    mode, capture = enc
    s3_client.put_object_for_role("Default", BUCKET, "r.txt", b"0123456789", user)
    capture.clear()
    s3_client.head_object_for_role("Default", BUCKET, "r.txt", user)
    s3_client.get_object_metadata_for_role("Default", BUCKET, "r.txt", user)
    s3_client.read_object_for_role("Default", BUCKET, "r.txt", user)
    s3_client.read_object_range_for_role("Default", BUCKET, "r.txt", 0, 3, user)
    _, chunks = s3_client.iter_object_for_role("Default", BUCKET, "r.txt", user)
    b"".join(chunks)
    assert capture.of("HeadObject") == [reads_expected(mode)] * 2
    assert capture.of("GetObject") == [reads_expected(mode)] * 3


def test_no_sse_headers_on_list_and_delete(enc, user):
    mode, capture = enc
    s3_client.put_object_for_role("Default", BUCKET, "gone.txt", b"x", user)
    capture.clear()
    client = s3_client.get_s3_client("Default")
    client.list_objects_v2(Bucket=BUCKET)
    client.list_buckets()
    client.delete_object(Bucket=BUCKET, Key="gone.txt")
    assert capture.requests and all(headers == {} for _, headers in capture.requests)


def test_unencrypted_role_sends_no_sse_headers(moto_s3, monkeypatch, user):
    capture = _encrypted(moto_s3, monkeypatch, None)
    s3_client.put_object_for_role("Default", BUCKET, "plain.txt", b"x", user)
    s3_client.read_object_for_role("Default", BUCKET, "plain.txt", user)
    assert capture.requests and all(headers == {} for _, headers in capture.requests)


def test_explicit_caller_parameters_are_not_overridden(moto_s3, monkeypatch):
    """setdefault: the handler fills, it never replaces what a request already carries."""
    _encrypted(moto_s3, monkeypatch, "SSE-S3")
    client = s3_client.get_s3_client("Default")
    seen = []
    client.meta.events.register(
        "request-created.s3.PutObject",
        lambda request, **kw: seen.append(request.headers["x-amz-server-side-encryption"]),
    )
    client.put_object(Bucket=BUCKET, Key="k", Body=b"x", ServerSideEncryption="aws:kms")
    assert seen == ["aws:kms"]


def test_encryption_change_rebuilds_client(moto_s3, monkeypatch):
    _encrypted(moto_s3, monkeypatch, "SSE-S3")
    first = s3_client.get_s3_client("Default")
    write_role(ROLE_FIELDS["SSE-KMS"])
    second = s3_client.get_s3_client("Default")
    assert second is not first


def test_encryption_change_mid_move_is_role_changed(moto_s3, monkeypatch):
    from another_s3_manager import config

    _encrypted(moto_s3, monkeypatch, "SSE-KMS")
    fingerprint = s3_client.role_storage_fingerprint("Default", config.load_config(force_reload=True))
    write_role({"sse_type": "SSE-KMS", "sse_kms_key_id": "alias/another-key"})
    with pytest.raises(MoveError) as caught:
        s3_client.require_storage_target("Default", fingerprint, config.load_config(force_reload=True))
    assert caught.value.code == "ROLE_CHANGED"
    assert KMS_ID not in fingerprint and "another-key" not in fingerprint


def test_presign_refused_for_sse_c(moto_s3, monkeypatch, user):
    _encrypted(moto_s3, monkeypatch, "SSE-C")
    built = []
    monkeypatch.setattr(s3_client, "get_s3_client", lambda *a, **k: built.append(a) or None)
    with pytest.raises(storage.PresignUnavailable) as caught:
        s3_client.generate_presigned_url_for_role("Default", BUCKET, "a.txt", user)
    assert caught.value.role == "Default"
    assert built == []  # refused before any client is built


def test_presign_ok_for_kms(moto_s3, monkeypatch, user):
    _encrypted(moto_s3, monkeypatch, "SSE-KMS")
    url = s3_client.generate_presigned_url_for_role("Default", BUCKET, "a.txt", user)
    assert url.startswith("https://") and "server-side-encryption" not in url.lower()


# ---- KMS key IDs never leave through S3 error texts (review item 4) ----


@pytest.mark.parametrize(
    "message",
    [
        f"The KMS key {KMS_ID} is disabled",
        "User is not authorized to use arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab",
    ],
)
def test_error_texts_lose_the_kms_key_id(moto_s3, monkeypatch, message):
    from botocore.exceptions import ClientError
    from botocore.stub import Stubber

    from another_s3_manager.errors import classify_boto_error

    _encrypted(moto_s3, monkeypatch, "SSE-KMS")
    client = s3_client.get_s3_client("Default")
    with Stubber(client) as stub:
        stub.add_client_error("put_object", service_error_code="KMS.DisabledException", service_message=message)
        with pytest.raises(ClientError) as caught:
            client.put_object(Bucket=BUCKET, Key="k", Body=b"x")
    texts = [str(caught.value), str(classify_boto_error(caught.value))]
    for text in texts:
        assert KMS_ID not in text and "arn:aws:kms" not in text
        assert "[KMS key]" in text


def test_classifier_redacts_kms_arns_without_the_client_handler():
    from botocore.exceptions import ClientError

    from another_s3_manager.errors import classify_boto_error

    error = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "no access to arn:aws:kms:us-east-1:1:key/x"}}, "PutObject"
    )
    assert "arn:aws:kms" not in str(classify_boto_error(error))


def test_ca_bundle_reaches_botocore_when_checks_are_on(monkeypatch, tmp_path):
    """verify=None lets botocore read AWS_CA_BUNDLE (a self-signed SSE-C endpoint is trusted, not skipped)."""
    assert s3_client._verify_arg(True) is None
    assert s3_client._verify_arg(False) is False
