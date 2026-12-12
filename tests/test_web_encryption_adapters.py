"""Thin web adapter checks for role encryption (ASM-85, spec 2.2, 2.3, 2.6)."""

import json
import logging

import pytest

from tests.test_admin_password_sync import _fresh_main
from tests.test_main import login

KEY = "0123456789abcdef0123456789abcdef"
KMS_ID = "alias/web-kms-key-5d1e"


def write_roles(*roles):
    from another_s3_manager import config

    config.CONFIG_FILE.write_text(json.dumps({"roles": list(roles)}), encoding="utf-8")


SSE_C_ROLE = {"name": "Default", "type": "default", "sse_type": "SSE-C", "sse_customer_key_env": "ASM_SSE_KEY_DEFAULT"}
KMS_ROLE = {
    "name": "kms",
    "type": "s3_compatible",
    "access_key_id": "AK",
    "secret_access_key": "kms-role-secret",
    "endpoint_url": "https://minio.example:9000",
    "sse_type": "SSE-KMS",
    "sse_kms_key_id": KMS_ID,
}


@pytest.fixture
def main_log(caplog, monkeypatch):
    logger = logging.getLogger("another_s3_manager.main")
    monkeypatch.setattr(logger, "disabled", False)
    monkeypatch.setattr(logger, "propagate", False)
    logger.addHandler(caplog.handler)
    yield caplog
    logger.removeHandler(caplog.handler)


def test_presigned_sse_c_answers_409_presign_unavailable(app_client, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_DEFAULT", KEY)
    write_roles(SSE_C_ROLE)
    _, headers = login(app_client)
    response = app_client.get("/api/buckets/enc-bucket/presigned?path=a.txt&role=Default&op=get", headers=headers)
    assert response.status_code == 409
    assert response.json()["detail"] == {
        "code": "PRESIGN_UNAVAILABLE",
        "message": "Temporary links aren't available for role 'Default': "
        "its objects are encrypted with a customer key (SSE-C).",
    }


def test_me_role_permissions_has_presign(app_client, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_DEFAULT", KEY)
    write_roles(SSE_C_ROLE, KMS_ROLE, {"name": "plain", "type": "default"})
    login(app_client)
    permissions = app_client.get("/api/me").json()["role_permissions"]
    assert permissions == {
        "Default": {"delete": True, "presign": False},
        "kms": {"delete": True, "presign": True},
        "plain": {"delete": True, "presign": True},
    }


def test_get_config_hides_kms_key_id_and_sets_flag(app_client, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_DEFAULT", KEY)
    write_roles(SSE_C_ROLE, KMS_ROLE, {"name": "kms-default", "type": "default", "sse_type": "SSE-KMS"})
    _, headers = login(app_client)
    body = app_client.get("/api/config", headers=headers).json()
    roles = {role["name"]: role for role in body["roles"]}
    assert "sse_kms_key_id" not in roles["kms"] and roles["kms"]["sse_kms_key_id_set"] is True
    assert roles["kms"]["sse_type"] == "SSE-KMS"
    assert "sse_kms_key_id_set" not in roles["kms-default"]
    assert roles["Default"]["sse_customer_key_env"] == "ASM_SSE_KEY_DEFAULT"
    assert KMS_ID not in json.dumps(body) and KEY not in json.dumps(body)


def test_export_keeps_file_role_kms_key_id_and_has_no_customer_key(app_client, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_DEFAULT", KEY)
    write_roles(SSE_C_ROLE, KMS_ROLE)
    _, headers = login(app_client)
    response = app_client.get("/api/config/export", headers=headers)
    assert response.status_code == 200
    roles = {role["name"]: role for role in response.json()["roles"]}
    assert roles["kms"]["sse_kms_key_id"] == KMS_ID  # owner decision Q3: the file backup keeps it
    assert roles["Default"]["sse_customer_key_env"] == "ASM_SSE_KEY_DEFAULT"
    assert KEY not in response.text


def test_startup_logs_encryption_without_values(monkeypatch, tmp_path, main_log):
    main = _fresh_main(monkeypatch, tmp_path)
    monkeypatch.setenv("ASM_SSE_KEY_DEFAULT", KEY)
    write_roles(SSE_C_ROLE, KMS_ROLE, {"name": "s3", "type": "default", "sse_type": "SSE-S3"})
    for key, value in {
        "S3_1_NAME": "envkms",
        "S3_1_ACCESS_KEY_ID": "AK",
        "S3_1_SECRET_ACCESS_KEY": "env-secret-value",
        "SSE_TYPE": "KMS",
    }.items():
        monkeypatch.setenv(key, value)
    with main_log.at_level(logging.INFO):
        main.run_startup_tasks()
    lines = [r.getMessage() for r in main_log.records if "server-side encryption" in r.getMessage()]
    assert lines == [
        "role envkms: server-side encryption SSE-KMS (default key)",
        "role Default: server-side encryption SSE-C (key from ASM_SSE_KEY_DEFAULT)",
        "role kms: server-side encryption SSE-KMS (key ID set)",
        "role s3: server-side encryption SSE-S3",
    ]
    assert KMS_ID not in main_log.text and KEY not in main_log.text


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        (
            {"sse_customer_key_env": "ASM_SSE_KEY_SSEC"},
            "config.json: role 'ssec': ASM_SSE_KEY_SSEC: is not set; it must hold the 32-byte SSE-C key",
        ),
        (
            {"sse_customer_key_env": "ASM_SSE_KEY_SSEC", "endpoint_url": "http://minio:9000", "use_ssl": False},
            "config.json: role 'ssec': endpoint: SSE-C sends the key with every request; use an HTTPS endpoint",
        ),
    ],
    ids=["missing-key", "http-endpoint"],
)
def test_serve_refuses_invalid_file_role_encryption_with_exit_1(tmp_path, fields, expected):
    """The image entry point: one CRITICAL line naming the role and variable, exit 1, no traceback."""
    import json
    import os
    import subprocess
    import sys

    role = {
        "name": "ssec",
        "type": "s3_compatible",
        "access_key_id": "AK",
        "secret_access_key": "file-secret-9c1e",
        "endpoint_url": "https://minio:9000",
        "sse_type": "SSE-C",
        **fields,
    }
    (tmp_path / "config.json").write_text(json.dumps({"roles": [role]}), encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith(("S3_", "ASM_SSE_KEY_"))}
    env.pop("SSE_KEY", None)
    env.pop("SSE_TYPE", None)
    env.update(
        {
            "DATA_DIR": str(tmp_path),
            "JWT_SECRET_KEY": "test-secret-key",
            "S3_FILE_MANAGER_CONFIG": str(tmp_path / "config.json"),
        }
    )
    result = subprocess.run(
        [sys.executable, "-c", "from another_s3_manager.main import serve; serve()"],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1, output
    assert expected in output
    assert "CRITICAL" in output
    assert "Traceback" not in output and "file-secret-9c1e" not in output
