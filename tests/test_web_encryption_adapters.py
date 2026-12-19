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


def test_export_only_marks_a_kms_key_id_and_has_no_customer_key(app_client, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_DEFAULT", KEY)
    write_roles(SSE_C_ROLE, KMS_ROLE)
    _, headers = login(app_client)
    response = app_client.get("/api/config/export", headers=headers)
    assert response.status_code == 200
    roles = {role["name"]: role for role in response.json()["roles"]}
    assert roles["kms"]["sse_kms_key_id_set"] is True and "sse_kms_key_id" not in roles["kms"]
    assert KMS_ID not in response.text
    assert roles["Default"]["sse_customer_key_env"] == "ASM_SSE_KEY_DEFAULT"
    assert KEY not in response.text


def test_startup_logs_encryption_without_values(monkeypatch, tmp_path, main_log):
    main = _fresh_main(monkeypatch, tmp_path)
    monkeypatch.setenv("ASM_SSE_KEY_DEFAULT", KEY)
    billing = {
        "name": "billing",
        "type": "s3_compatible",
        "access_key_id": "AK",
        "secret_access_key": "billing-secret",
        "endpoint_url": "https://s3.example.com:9000/",
        "sse_type": "SSE-C",
        "sse_customer_key_env": "ASM_SSE_KEY_BILLING",
    }
    monkeypatch.setenv("ASM_SSE_KEY_BILLING", KEY)
    write_roles(SSE_C_ROLE, KMS_ROLE, {"name": "s3", "type": "default", "sse_type": "SSE-S3"}, billing)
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
        "role 'envkms': server-side encryption SSE-KMS (default key)",
        "role 'Default': server-side encryption SSE-C, type default, key from ASM_SSE_KEY_DEFAULT, "
        "endpoint AWS default",
        "role 'kms': server-side encryption SSE-KMS (key ID set)",
        "role 's3': server-side encryption SSE-S3",
        # The operator checks where the key goes before setting the variable.
        "role 'billing': server-side encryption SSE-C, type s3_compatible, key from ASM_SSE_KEY_BILLING, "
        "endpoint s3.example.com",
    ]
    assert KMS_ID not in main_log.text and KEY not in main_log.text


def _startup_env(tmp_path, role):
    import os

    (tmp_path / "config.json").write_text(json.dumps({"roles": [role]}), encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith(("S3_", "ASM_SSE_KEY_"))}
    env.pop("SSE_KEY", None)
    env.pop("SSE_TYPE", None)
    env.update(
        {
            "DATA_DIR": str(tmp_path),
            "JWT_SECRET_KEY": "test-secret-key",
            "ADMIN_PASSWORD": "Startup-Test-Pass-7c2b",
            "S3_FILE_MANAGER_CONFIG": str(tmp_path / "config.json"),
        }
    )
    return env


SSEC_FILE_ROLE = {
    "name": "ssec",
    "type": "s3_compatible",
    "access_key_id": "AK",
    "secret_access_key": "file-secret-9c1e",
    "endpoint_url": "https://minio:9000",
    "sse_type": "SSE-C",
    "sse_customer_key_env": "ASM_SSE_KEY_SSEC",
}


def test_serve_refuses_an_http_sse_c_endpoint_with_exit_1(tmp_path):
    """Unsafe setups stop the image entry point: one CRITICAL line naming the role, exit 1, no traceback."""
    import subprocess
    import sys

    env = _startup_env(tmp_path, {**SSEC_FILE_ROLE, "endpoint_url": "http://minio:9000", "use_ssl": False})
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
    reason = "role 'ssec': endpoint: SSE-C sends the key with every request; use an HTTPS endpoint"
    assert f"The managed configuration file {env['S3_FILE_MANAGER_CONFIG']}: {reason}" in output
    assert "CRITICAL" in output
    assert "Traceback" not in output and "file-secret-9c1e" not in output


def test_startup_with_a_missing_sse_c_key_warns_and_completes(tmp_path):
    """A missing key never stops the instance: one WARNING naming the role and variable, startup finishes."""
    import subprocess
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[1]  # alembic.ini lives there
    env = _startup_env(tmp_path, SSEC_FILE_ROLE)
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from another_s3_manager.main import run_startup_tasks; run_startup_tasks(); print('STARTUP-DONE')",
        ],
        env=env,
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=180,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "STARTUP-DONE" in output
    assert "WARNING" in output
    assert "role ssec: SSE-C key variable ASM_SSE_KEY_SSEC is not set; the role refuses its S3 requests" in output
    assert "CRITICAL" not in output and "Traceback" not in output and "file-secret-9c1e" not in output


def test_role_without_its_sse_c_key_refuses_its_requests_only(app_client, monkeypatch):
    """Fail closed per role: the role's S3 requests are refused naming the variable; config stays valid."""
    from another_s3_manager import s3_client

    monkeypatch.delenv("ASM_SSE_KEY_SSEC", raising=False)
    write_roles(SSEC_FILE_ROLE, {"name": "plain", "type": "default"})
    from another_s3_manager import config

    config.load_config(force_reload=True)
    with pytest.raises(ValueError, match="ASM_SSE_KEY_SSEC: is not set"):
        s3_client.get_s3_client("ssec")
    _, headers = login(app_client)
    response = app_client.get("/api/buckets?role=ssec", headers=headers)
    assert response.status_code >= 400
    assert "file-secret-9c1e" not in response.text
