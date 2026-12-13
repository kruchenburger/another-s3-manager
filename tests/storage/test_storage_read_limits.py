"""Storage rule: an MCP read never returns, or loads, more than its read cap.

The cap is checked on the bytes the GET actually produced (C-04 / DDD audit H02), not only on
an earlier HEAD. The pure rule is ``storage.check_read_size``; the bounded read is
``read_object_for_role(..., max_bytes=...)``. The read_file adapter is checked thinly in
tests/test_mcp_read_file.py.
"""

import pytest
from botocore.exceptions import ClientError

from another_s3_manager import s3_client, storage

CAP = 1024
USER = {"username": "u", "is_admin": True, "allowed_roles": []}


# --- pure rule ---


def test_storage_read_at_the_cap_is_allowed():
    storage.check_read_size(CAP, CAP)


def test_storage_read_one_byte_over_the_cap_is_refused():
    with pytest.raises(storage.ReadTooLarge) as caught:
        storage.check_read_size(CAP + 1, CAP)
    assert (caught.value.size, caught.value.limit) == (CAP + 1, CAP)
    assert not isinstance(caught.value, ValueError)


# --- bounded read against a fake S3 ---


class _Body:
    """A streaming body of ``size`` bytes that records every read() limit."""

    def __init__(self, size):
        self.remaining = size
        self.reads = []
        self.closed = False

    def read(self, amt=None):
        self.reads.append(amt)
        n = self.remaining if amt is None else min(amt, self.remaining)
        self.remaining -= n
        return b"A" * n

    def close(self):
        self.closed = True


class _FakeS3:
    """get_object answers with ``responses`` in order; records the call kwargs."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def get_object(self, **kwargs):
        self.calls.append(kwargs)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


@pytest.fixture
def fake_s3(monkeypatch):
    def install(*responses):
        fake = _FakeS3(*responses)
        monkeypatch.setattr(s3_client, "get_s3_client", lambda role=None: fake)
        monkeypatch.setattr(s3_client, "_validate_bucket_access", lambda role, bucket, user: None)
        return fake

    return install


def test_storage_capped_read_asks_for_a_range_and_reads_at_most_cap_plus_one(fake_s3):
    body = _Body(2 * 1024 * 1024)  # a storage that ignores Range and streams 2 MiB
    fake = fake_s3({"Body": body})
    with pytest.raises(storage.ReadTooLarge) as caught:
        s3_client.read_object_for_role("Default", "b", "notes.txt", USER, max_bytes=CAP)
    assert fake.calls[0]["Range"] == f"bytes=0-{CAP}"
    assert body.reads == [CAP + 1]
    assert body.closed
    assert caught.value.limit == CAP


def test_storage_capped_read_reports_the_full_size_from_content_range(fake_s3):
    fake_s3({"Body": _Body(CAP + 1), "ContentRange": f"bytes 0-{CAP}/2097152"})
    with pytest.raises(storage.ReadTooLarge) as caught:
        s3_client.read_object_for_role("Default", "b", "notes.txt", USER, max_bytes=CAP)
    assert caught.value.size == 2097152


def test_storage_capped_read_returns_an_object_exactly_at_the_cap(fake_s3):
    fake_s3({"Body": _Body(CAP), "ContentRange": f"bytes 0-{CAP - 1}/{CAP}"})
    assert s3_client.read_object_for_role("Default", "b", "notes.txt", USER, max_bytes=CAP) == b"A" * CAP


def test_storage_capped_read_of_an_empty_object_is_empty(fake_s3):
    invalid_range = ClientError(
        {"Error": {"Code": "InvalidRange", "Message": "unsatisfiable"}, "ResponseMetadata": {"HTTPStatusCode": 416}},
        "GetObject",
    )
    fake_s3(invalid_range)
    assert s3_client.read_object_for_role("Default", "b", "empty.txt", USER, max_bytes=CAP) == b""


def test_storage_uncapped_read_is_unchanged(fake_s3):
    fake = fake_s3({"Body": _Body(10)})
    assert s3_client.read_object_for_role("Default", "b", "notes.txt", USER) == b"A" * 10
    assert "Range" not in fake.calls[0]


def test_storage_range_read_never_returns_more_than_the_range(fake_s3):
    body = _Body(1024 * 1024)  # Range ignored by the storage
    fake_s3({"Body": body})
    sample = s3_client.read_object_range_for_role("Default", "b", "noext", 0, 8191, USER)
    assert len(sample) == 8192
    assert body.reads == [8192]
