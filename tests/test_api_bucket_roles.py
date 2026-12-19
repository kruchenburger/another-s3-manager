"""Role validation at the REST bucket boundary."""

import pytest

from tests.settings_store import own_settings
from tests.test_main import create_user, login

ENDPOINTS = ["buckets", "files", "upload", "download", "presigned", "delete"]


def bucket_request(client, endpoint, role, headers):
    params = {"path": "file.txt"}
    if role is not None:
        params["role"] = role
    if endpoint == "upload":
        data = {"key": "file.txt"}
        if role is not None:
            data["role"] = role
        return client.post(
            "/api/buckets/test-bucket/upload",
            data=data,
            files={"file": ("file.txt", b"hello", "text/plain")},
            headers=headers,
        )
    url = "/api/buckets" if endpoint == "buckets" else f"/api/buckets/test-bucket/{endpoint}"
    if endpoint == "delete":
        return client.delete("/api/buckets/test-bucket/files", params=params, headers=headers)
    return client.get(url, params=params, headers=headers)


def _assert_bucket_role_validation(app_client, mocker, endpoint, role, actor, expected):
    if actor != "admin":
        create_user(actor, password="password123", allowed_roles=[] if actor == "denied" else ["Default", "Unknown"])
    _, headers = login(app_client, actor, "admin123" if actor == "admin" else "password123")
    factory = mocker.patch(
        "another_s3_manager.s3_client.get_s3_client", side_effect=AssertionError("Unexpected S3 client")
    )
    response = bucket_request(app_client, endpoint, role, headers)
    factory.assert_not_called()
    assert response.status_code == expected, response.text
    if role is None or not role.strip():
        assert response.json() == {
            "detail": {"code": "ROLE_REQUIRED", "message": "A role is required for this request."}
        }


# Wiring per endpoint: a missing role and a role the actor is not granted. The role-grant matrix
# itself lives in tests/access/test_access_role_grant.py.
@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize(
    "role,actor,expected",
    [
        (None, "member", 400),
        ("Default", "denied", 403),
    ],
)
def test_bucket_role_validation(app_client, mocker, endpoint, role, actor, expected):
    _assert_bucket_role_validation(app_client, mocker, endpoint, role, actor, expected)


# The remaining role-value codes, on one endpoint.
@pytest.mark.parametrize(
    "role,actor,expected",
    [
        ("", "member", 400),
        (" \t ", "member", 400),
        ("Unknown", "admin", 400),
        ("Unknown", "member", 403),
    ],
)
def test_bucket_role_validation_codes(app_client, mocker, role, actor, expected):
    _assert_bucket_role_validation(app_client, mocker, "files", role, actor, expected)


def test_invalid_allowlist_rejected_before_save_or_grant_pruning(app_client, stored_settings, mocker):
    from another_s3_manager import config

    _, headers = login(app_client)
    payload = own_settings()
    before = config.CONFIG_FILE.read_bytes()
    payload["roles"].append({"name": "Reports", "type": "default", "allowed_buckets": "team-data"})
    prune = mocker.patch("another_s3_manager.users.prune_role_grants")

    response = app_client.post("/api/config", json=payload, headers=headers)

    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert "Reports" in detail and "allowed_buckets" in detail
    prune.assert_not_called()
    assert config.CONFIG_FILE.read_bytes() == before


def test_explicit_role_lists_configured_buckets(app_client, mocker):
    from another_s3_manager.config import load_config
    from tests.settings_store import save_config

    config = load_config()
    config["roles"][0]["allowed_buckets"] = [" Test-Bucket "]
    save_config(config)
    create_user("member", password="password123", allowed_roles=["Default"])
    _, headers = login(app_client, "member", "password123")
    factory = mocker.patch("another_s3_manager.s3_client.get_s3_client")
    response = bucket_request(app_client, "buckets", "Default", headers)
    assert response.status_code == 200
    assert response.json() == ["test-bucket"]
    assert app_client.get("/api/buckets/bucket/files?role=Default", headers=headers).status_code == 403
    factory.assert_not_called()


@pytest.mark.parametrize("endpoint", [e for e in ENDPOINTS if e != "buckets"])
def test_bucket_scope_is_enforced(app_client, mocker, endpoint):
    from another_s3_manager.config import load_config
    from tests.settings_store import save_config

    config = load_config()
    config["roles"][0]["allowed_buckets"] = ["other-bucket"]
    save_config(config)
    _, headers = login(app_client)
    factory = mocker.patch("another_s3_manager.s3_client.get_s3_client")
    response = bucket_request(app_client, endpoint, "Default", headers)
    factory.assert_not_called()
    assert response.status_code == 403, response.text
