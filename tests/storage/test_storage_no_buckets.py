"""A role with "No buckets" lists nothing, and nobody asks S3 about it (ASM-14, spec 10)."""

from unittest.mock import Mock

import pytest
from tests.configuration.stored_config import DatabaseStore
from tests.test_mcp_tools import _call, _fake_request, alice_user, tool_registry  # noqa: F401

from another_s3_manager import s3_client, storage_service
from another_s3_manager.errors import S3OperationError
from another_s3_manager.mcp_server import McpError

ADMIN = {"username": "root", "is_admin": True}
MEMBER = {"username": "m", "is_admin": False, "allowed_roles": ["Default"]}


@pytest.fixture
def no_s3(monkeypatch):
    factory = Mock(side_effect=AssertionError("Unexpected S3 client"))
    monkeypatch.setattr("another_s3_manager.s3_client.get_s3_client", factory)
    return factory


@pytest.fixture
def closed(monkeypatch, no_s3):
    return DatabaseStore(monkeypatch, {"roles": [{"name": "Default", "type": "default", "allowed_buckets": []}]})


@pytest.mark.parametrize("user", [ADMIN, MEMBER])
def test_listing_is_empty_without_a_client(closed, no_s3, user):
    assert storage_service.list_buckets_for_role("Default", user) == []
    no_s3.assert_not_called()


def test_a_role_closed_just_before_the_operation_is_admitted_has_no_buckets_either(closed, no_s3):
    assert s3_client.list_buckets_for_role("Default", ADMIN) == []
    no_s3.assert_not_called()


def test_the_grant_is_still_checked(closed):
    with pytest.raises(PermissionError):
        storage_service.list_buckets_for_role("Default", {**MEMBER, "allowed_roles": []})


def test_an_unusable_role_is_not_mistaken_for_one_without_buckets(monkeypatch):
    """Its invalid bucket list is replaced by an empty one."""
    broken = {"name": "Default", "type": "default", "allowed_buckets": "data"}
    DatabaseStore(monkeypatch, {"roles": [broken]})
    asked = Mock(side_effect=S3OperationError("Unavailable", "unavailable"))
    monkeypatch.setattr("another_s3_manager.s3_client.list_buckets_for_role", asked)
    with pytest.raises(S3OperationError):
        storage_service.list_buckets_for_role("Default", ADMIN)
    asked.assert_called_once_with("Default", ADMIN)


@pytest.mark.asyncio
async def test_mcp_lists_no_buckets_and_refuses_every_bucket(closed, no_s3, alice_user, tool_registry):  # noqa: F811
    request = _fake_request(alice_user[1])
    listed = await _call(tool_registry, "list_buckets", request, role="Default")
    assert listed["buckets"] == []
    with pytest.raises(McpError) as caught:
        await _call(tool_registry, "list_files", request, role="Default", bucket="data", path="")
    assert caught.value.code == "BUCKET_NOT_ALLOWED"
    no_s3.assert_not_called()
