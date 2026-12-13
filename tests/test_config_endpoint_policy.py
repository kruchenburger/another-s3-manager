"""Exercise endpoint policy at the config publication boundary."""

import json
import socket

import pytest

from another_s3_manager import config
from tests.test_main import login


def role(url):
    return {
        "name": "store",
        "type": "s3_compatible",
        "access_key_id": "id",
        "secret_access_key": "fixture",
        "endpoint_url": url,
    }


BAD_URL = (
    "Role 'store': endpoint_url must be an http:// or https:// URL with a plain host name or IP address, "
    "without credentials, query or fragment."
)
NEVER = "Role 'store': endpoint_url points at a link-local or cloud metadata address. ASM does not connect to those."
INTERNAL = (
    "Role 'store': endpoint_url points at a private or loopback address that the operator has not allowed. "
    "Ask the operator to add {} to ASM_ALLOWED_STORAGE_ORIGINS."
)


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("http://127.1", BAD_URL),
        (123, BAD_URL),
        ("https://user:secret@store", BAD_URL),
        ("http://169.254.169.254", NEVER),
        ("http://[::ffff:169.254.170.23]", NEVER),
        ("http://METADATA./path", NEVER),
        ("https://metadata.google.internal", NEVER),
        ("http://localhost:80", INTERNAL.format("http://localhost")),
        ("https://S3.Localhost.:9443/path", INTERNAL.format("https://s3.localhost:9443")),
        ("http://10.0.0.1", INTERNAL.format("http://10.0.0.1")),
        ("https://[::1]:9443", INTERNAL.format("https://[::1]:9443")),
    ],
)
def test_new_endpoint_answers_422(monkeypatch, url, message):
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", "none")
    with pytest.raises(config.ConfigUpdateError) as caught:
        config.prepare_config_update({"roles": [role(url)]}, {})
    assert (caught.value.status_code, caught.value.detail) == (422, message)


def test_web_save_refuses_metadata_without_publishing(app_client):
    _, headers = login(app_client)
    before = config.CONFIG_FILE.read_bytes()
    response = app_client.post("/api/config", json={"roles": [role("http://metadata")]}, headers=headers)
    assert response.status_code == 422
    assert response.json()["detail"] == NEVER
    assert config.CONFIG_FILE.read_bytes() == before


def test_strict_save_without_dns_preserves_path(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: pytest.fail("DNS during save"))
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", "http://localhost:9000")
    for url in ("https://example.org/storage/v1/s3", "http://minio:9000", "http://LOCALHOST.:9000/path"):
        saved = config.prepare_config_update({"roles": [role(url)]}, {})
        assert saved["roles"][0]["endpoint_url"] == url


def test_default_accepts_internal_and_aws_without_endpoint(monkeypatch):
    config.prepare_config_update({"roles": [role("http://127.0.0.1:9000")]}, {})
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", "none")
    config.prepare_config_update({"roles": [{"name": "aws", "type": "default"}]}, {})


@pytest.mark.parametrize("url", ["http://metadata", "http://localhost", "http://127.1"])
def test_load_and_unrelated_save_leave_existing_endpoint_alone(monkeypatch, url):
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", "none")
    config.CONFIG_FILE.write_text(json.dumps({"roles": [role(url)]}), encoding="utf-8")
    old = config.load_config(force_reload=True)
    updated = config.prepare_config_update({"roles": [dict(role(url), description="new description")]}, old)
    assert updated["roles"][0]["endpoint_url"] == url
    with pytest.raises(config.ConfigUpdateError) as caught:
        config.prepare_config_update({"roles": [role("http://metadata/new")]}, old)
    assert (caught.value.status_code, caught.value.detail) == (422, NEVER)


def test_existing_s3_endpoint_is_compared_after_trimming(monkeypatch):
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", "none")
    old = {"roles": [role(" http://localhost ")]}
    updated = config.prepare_config_update({"roles": [dict(old["roles"][0], description="edited")]}, old)
    assert updated["roles"][0]["endpoint_url"] == "http://localhost"


@pytest.mark.parametrize(("writable", "marker"), [(False, False), (True, True)])
def test_file_role_cannot_claim_exemption(monkeypatch, writable, marker):
    monkeypatch.setattr(config, "is_config_writable", lambda: writable)
    sent = {"name": "store", "type": "default", "endpoint_url": "http://metadata", "managed_by_env": marker}
    with pytest.raises(config.ConfigUpdateError) as caught:
        config.prepare_config_update({"roles": [sent]}, {})
    assert (caught.value.status_code, caught.value.detail) == (422, NEVER)


def test_env_role_exempt_by_name(monkeypatch):
    monkeypatch.setenv("S3_1_NAME", "store")
    monkeypatch.setenv("S3_1_ENDPOINT", "169.254.169.254")
    monkeypatch.setenv("S3_1_ACCESS_KEY_ID", "id")
    monkeypatch.setenv("S3_1_SECRET_ACCESS_KEY", "fixture")
    assert config.env_role_names() == {"store"}
    env_role = dict(config.env_roles()[0])
    del env_role["secret_access_key"]
    saved = config.prepare_config_update({"roles": [env_role]}, {})
    assert saved["roles"] == []
