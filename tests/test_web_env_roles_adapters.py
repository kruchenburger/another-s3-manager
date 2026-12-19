"""Thin web adapter checks for s3manager environment roles (spec 2.3, 2.5)."""

import json
import logging

import pytest

from another_s3_manager import access, config, users
from tests.configuration.stored_config import rows
from tests.settings_store import import_settings, own_settings, save_config, sent_back
from tests.test_admin_password_sync import _fresh_main
from tests.test_main import login
from tests.test_role_grants import member

SECRET = "Sm0ke-Secret-9f2c"
LOCAL = {
    "S3_1_NAME": "local",
    "S3_1_ENDPOINT": "minio:9000",
    "S3_1_ACCESS_KEY_ID": "smokeadmin",
    "S3_1_SECRET_ACCESS_KEY": SECRET,
    "S3_1_USE_SSL": "false",
}
# An AWS-endpoint credentials role, so moto intercepts it.
AWS = {"S3_1_NAME": "envaws", "S3_1_ACCESS_KEY_ID": "testing", "S3_1_SECRET_ACCESS_KEY": "aws-env-secret-1234"}


def set_env(monkeypatch, values):
    for key, value in values.items():
        monkeypatch.setenv(key, value)


@pytest.fixture
def main_log(caplog, monkeypatch):
    logger = logging.getLogger("another_s3_manager.main")
    monkeypatch.setattr(logger, "disabled", False)
    monkeypatch.setattr(logger, "propagate", False)
    logger.addHandler(caplog.handler)
    yield caplog
    logger.removeHandler(caplog.handler)


def test_get_config_marks_env_roles_and_hides_secret(app_client, monkeypatch):
    set_env(monkeypatch, LOCAL)
    _, headers = login(app_client)
    body = app_client.get("/api/config", headers=headers).json()
    local, file_role = body["roles"]
    assert local["name"] == "local" and local["managed_by_env"] is True
    assert "secret_access_key" not in local
    assert "managed_by_env" not in file_role
    assert SECRET not in str(body)


def test_post_config_without_env_role_keeps_grants(app_client, stored_settings, monkeypatch):
    set_env(monkeypatch, LOCAL)
    member(("local",))
    _, headers = login(app_client)
    pruned = []
    real_prune = access.prune_role_grants_in_transaction
    monkeypatch.setattr(
        access,
        "prune_role_grants_in_transaction",
        lambda session, names: pruned.append(set(names)) or real_prune(session, names),
    )
    payload = own_settings()  # what the SPA sends: no env role
    payload["roles"].append({"name": "Extra", "type": "default"})
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    assert pruned == [{"Extra"}]
    assert users.get_user_by_username("member")["allowed_roles"] == ["local"]
    assert '"local"' not in rows()[2] and SECRET not in rows()[2]


def test_post_config_edited_env_role_answers_422(app_client, stored_settings, monkeypatch):
    set_env(monkeypatch, LOCAL)
    _, headers = login(app_client)
    payload = config.load_config(force_reload=True)
    payload["roles"][0]["allowed_buckets"] = ["other"]
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 422
    assert response.json()["detail"] == (
        "Role 'local' is set by environment variables and can't be changed here. Change S3_1_* and restart."
    )


def test_export_has_no_env_roles_or_secret(app_client, monkeypatch):
    set_env(monkeypatch, LOCAL)
    _, headers = login(app_client)
    response = app_client.get("/api/config/export", headers=headers)
    assert response.status_code == 200
    assert '"local"' not in response.text and SECRET not in response.text
    assert [role["name"] for role in response.json()["roles"]] == ["Default"]


def test_app_info_exposes_cookie_secure(app_client):
    # conftest runs the suite over plain HTTP with COOKIE_SECURE=false.
    assert app_client.get("/api/app-info").json()["cookie_secure"] is False


def test_startup_exits_on_refusal(monkeypatch, tmp_path, main_log):
    main = _fresh_main(monkeypatch, tmp_path)
    set_env(monkeypatch, {**LOCAL, "S3_1_USE_SSL": "yes"})
    with main_log.at_level(logging.INFO), pytest.raises(SystemExit) as caught:
        main.run_startup_tasks()
    assert caught.value.code == 1
    critical = [r.getMessage() for r in main_log.records if r.levelno == logging.CRITICAL]
    assert len(critical) == 1 and critical[0].startswith("s3manager environment: S3_1_USE_SSL must be one of")


def test_startup_logs_warnings_without_secrets(monkeypatch, tmp_path, main_log):
    main = _fresh_main(monkeypatch, tmp_path)
    set_env(monkeypatch, {**LOCAL, "LIST_RECURSIVE": "true", "TZ": "Europe/Berlin", "SSE_KEY": "sse-key-value-42"})
    with main_log.at_level(logging.INFO):
        main.run_startup_tasks()
    lines = [r.getMessage() for r in main_log.records if r.getMessage().startswith("s3manager environment")]
    assert lines == [
        "s3manager environment: LIST_RECURSIVE is ignored: ASM lists one folder level at a time; "
        "MCP list_files has recursive",
        "s3manager environment: SSE_KEY is ignored without SSE_TYPE; its value is not logged",
        "s3manager environment: 1 role(s) from environment: local",
    ]
    assert SECRET not in main_log.text and "sse-key-value-42" not in main_log.text


def test_startup_refuses_default_admin_password_in_compat(monkeypatch, tmp_path, main_log):
    main = _fresh_main(monkeypatch, tmp_path)
    set_env(monkeypatch, LOCAL)
    monkeypatch.delenv("ADMIN_PASSWORD")
    with pytest.raises(SystemExit) as caught:
        main.run_startup_tasks()
    assert caught.value.code == 1
    assert 'ADMIN_PASSWORD: "<a strong password>"' in main_log.text


def test_startup_without_compat_keeps_default_admin_password_a_warning(monkeypatch, tmp_path, main_log):
    main = _fresh_main(monkeypatch, tmp_path)
    monkeypatch.delenv("ADMIN_PASSWORD")
    main.run_startup_tasks()
    assert "ADMIN_PASSWORD is the default" in main_log.text


def test_env_role_reaches_storage(app_client, moto_s3, monkeypatch):
    set_env(monkeypatch, AWS)
    moto_s3.create_bucket(Bucket="env-bucket")
    _, headers = login(app_client)
    response = app_client.get("/api/buckets?role=envaws", headers=headers)
    assert response.status_code == 200, response.text
    assert "env-bucket" in response.json()


def test_allow_delete_false_blocks_web_delete(app_client, moto_s3, monkeypatch):
    set_env(monkeypatch, {**AWS, "ALLOW_DELETE": "false"})
    moto_s3.create_bucket(Bucket="env-bucket")
    moto_s3.put_object(Bucket="env-bucket", Key="keep.txt", Body=b"x")
    _, headers = login(app_client)
    response = app_client.delete("/api/buckets/env-bucket/files?path=keep.txt&role=envaws", headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"] == {
        "code": "DELETION_DISABLED_FOR_ROLE",
        "message": "Deleting is turned off for role 'envaws'",
    }
    assert moto_s3.get_object(Bucket="env-bucket", Key="keep.txt")["Body"].read() == b"x"


def test_post_config_env_role_with_other_secret_answers_422(app_client, stored_settings, monkeypatch):
    set_env(monkeypatch, LOCAL)
    _, headers = login(app_client)
    payload = app_client.get("/api/config", headers=headers).json()
    payload["roles"][0]["secret_access_key"] = "another-secret-value"
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 422
    assert "another-secret-value" not in response.text


def test_post_config_env_role_as_get_shows_it_is_accepted(app_client, stored_settings, monkeypatch):
    set_env(monkeypatch, LOCAL)
    _, headers = login(app_client)
    shown = app_client.get("/api/config", headers=headers).json()
    payload = sent_back(shown)
    payload["roles"][0] = {**shown["roles"][0], "secret_access_key": "***REDACTED***"}
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text


def test_import_refuses_invalid_env_with_exit_1_and_no_traceback(tmp_path):
    """The real entry point: a refusal is CRITICAL line(s) and exit 1, before uvicorn starts."""
    import os
    import subprocess
    import sys

    env = {key: value for key, value in os.environ.items() if not key.startswith("S3_")}
    env.update({**LOCAL, "S3_1_USE_SSL": "yes", "DATA_DIR": str(tmp_path), "JWT_SECRET_KEY": "test-secret-key"})
    env["S3_FILE_MANAGER_CONFIG"] = str(tmp_path / "config.json")
    result = subprocess.run(
        [sys.executable, "-c", "import another_s3_manager.main"],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1, output
    assert "s3manager environment: S3_1_USE_SSL must be one of" in output
    assert "Traceback" not in output and SECRET not in output


def test_serve_refusal_is_a_plain_exit_before_uvicorn(mocker, monkeypatch):
    """The image entry point: startup runs first, so a refusal never reaches uvicorn."""
    import uvicorn

    from another_s3_manager import main

    monkeypatch.setattr(main, "_startup_done", False)
    mocker.patch.object(main, "run_startup_tasks", side_effect=SystemExit(1))
    started = mocker.patch.object(uvicorn, "run")
    with pytest.raises(SystemExit) as caught:
        main.serve()
    assert caught.value.code == 1
    started.assert_not_called()
    assert main._startup_done is False


async def test_serve_runs_startup_once_then_lifespan_skips_it(mocker, monkeypatch):
    import contextlib

    import uvicorn

    from another_s3_manager import main

    monkeypatch.setattr(main, "_startup_done", False)
    startup = mocker.patch.object(main, "run_startup_tasks")
    started = mocker.patch.object(uvicorn, "run")
    main.serve()
    startup.assert_called_once_with()
    started.assert_called_once()
    assert started.call_args.args[0] is main.app

    @contextlib.asynccontextmanager
    async def _fake_run():
        yield

    mocker.patch.object(main, "_mcp_instance", mocker.Mock(session_manager=mocker.Mock(run=_fake_run)))
    async with main.lifespan(main.app):
        pass
    startup.assert_called_once_with()  # not again in the lifespan


async def test_lifespan_lets_a_refusal_propagate_in_other_hosts(mocker, monkeypatch):
    """No os._exit: an embedding host (tests, an ASGI CLI) sees an ordinary SystemExit."""
    from another_s3_manager import main

    monkeypatch.setattr(main, "_startup_done", False)
    mocker.patch.object(main, "run_startup_tasks", side_effect=SystemExit(1))
    with pytest.raises(SystemExit) as caught:
        async with main.lifespan(main.app):
            pass
    assert caught.value.code == 1


def test_startup_refusal_names_force_when_ui_password_blocks_env(monkeypatch, tmp_path, main_log):
    from another_s3_manager.constants import DEFAULT_ADMIN_PASSWORD, PASSWORD_SET_VIA_UI
    from tests.test_admin_password_sync import _seed_admin

    main = _fresh_main(monkeypatch, tmp_path)
    main._run_alembic_upgrade()
    _seed_admin(DEFAULT_ADMIN_PASSWORD, PASSWORD_SET_VIA_UI)
    set_env(monkeypatch, LOCAL)
    monkeypatch.setenv("ADMIN_PASSWORD", "Str0ng-Operator-Pass")
    monkeypatch.delenv("ADMIN_PASSWORD_FORCE", raising=False)
    with pytest.raises(SystemExit) as caught:
        main.run_startup_tasks()
    assert caught.value.code == 1
    assert "last set in the web UI" in main_log.text
    assert 'ADMIN_PASSWORD_FORCE: "1"' in main_log.text
    assert "Str0ng-Operator-Pass" not in main_log.text
    # The named mechanism really unblocks the start.
    monkeypatch.setenv("ADMIN_PASSWORD_FORCE", "1")
    main.run_startup_tasks()


def test_startup_warns_when_default_placeholder_yields(monkeypatch, tmp_path, main_log):
    main = _fresh_main(monkeypatch, tmp_path)
    main._run_alembic_upgrade()
    member(("Default",), username="first")
    member(("Default", "Other"), username="second")
    # A fully migrated config whose only role is the untouched first-boot placeholder.
    current = own_settings()
    current["roles"] = [dict(config._DEFAULT_ROLE_PLACEHOLDER)]
    save_config(current)
    set_env(monkeypatch, {"ACCESS_KEY_ID": "AK", "SECRET_ACCESS_KEY": SECRET})
    with main_log.at_level(logging.WARNING):
        main.run_startup_tasks()
    assert "role Default now uses credentials from the environment; 2 user(s) hold a grant to it" in main_log.text
    assert SECRET not in main_log.text


def test_startup_without_yield_has_no_default_warning(monkeypatch, tmp_path, main_log):
    main = _fresh_main(monkeypatch, tmp_path)
    set_env(monkeypatch, LOCAL)
    with main_log.at_level(logging.WARNING):
        main.run_startup_tasks()
    assert "role Default now uses" not in main_log.text


def test_compat_off_after_saves_gives_default_and_grants_back(app_client, stored_settings, monkeypatch):
    current = own_settings()
    current["roles"] = [dict(config._DEFAULT_ROLE_PLACEHOLDER), {"name": "Files", "type": "default"}]
    save_config(current)
    member(("Default",))
    set_env(monkeypatch, {"ACCESS_KEY_ID": "AK", "SECRET_ACCESS_KEY": SECRET})
    _, headers = login(app_client)
    payload = own_settings()
    payload["roles"] = [role for role in payload["roles"] if role["name"] != "Default"]  # what the SPA sends
    payload["roles"].append({"name": "Extra", "type": "default"})
    assert app_client.post("/api/config", json=payload, headers=headers).status_code == 200
    monkeypatch.setenv("S3MANAGER_COMPAT", "off")
    import_settings(monkeypatch)  # the restart a changed environment needs; nothing is imported again
    roles = {role["name"]: role for role in config.load_config(force_reload=True)["roles"]}
    assert roles["Default"] == config._DEFAULT_ROLE_PLACEHOLDER
    assert users.get_user_by_username("member")["allowed_roles"] == ["Default"]


def test_startup_keeps_long_env_role_on_sqlite(monkeypatch, tmp_path):
    main = _fresh_main(monkeypatch, tmp_path)
    name = "r" * 300
    set_env(monkeypatch, {**LOCAL, "S3_1_NAME": name})
    main.run_startup_tasks()
    assert config.load_config()["roles"][0]["name"] == name


@pytest.mark.parametrize("source", ["file", "env", "issuer"])
def test_startup_refuses_unstorable_names_on_server(monkeypatch, tmp_path, main_log, source):
    from another_s3_manager import database

    main = _fresh_main(monkeypatch, tmp_path)
    monkeypatch.setattr(database.get_engine().dialect, "name", "mysql")
    name = "x" * 300
    if source == "env":
        set_env(monkeypatch, {**LOCAL, "S3_1_NAME": name})
    elif source == "file":
        config.CONFIG_FILE.write_text(json.dumps({"roles": [{"type": "default", "name": name}]}))
        # SQLite can't run the server's locking statement, so the pretended server begins after it.
        monkeypatch.setattr(database.get_engine().dialect, "name", "sqlite")
        activate = config.activate

        def activated(clear_clients):
            activate(clear_clients)
            monkeypatch.setattr(database.get_engine().dialect, "name", "mysql")

        monkeypatch.setattr(config, "activate", activated)
    else:
        set_env(
            monkeypatch,
            {
                "OIDC_ISSUER": "https://issuer.example/" + name,
                "PUBLIC_URL": "https://asm.example",
                "OIDC_CLIENT_ID": "asm",
                "COOKIE_SECURE": "true",
            },
        )
    with main_log.at_level(logging.INFO), pytest.raises(SystemExit) as caught:
        main.run_startup_tasks()
    assert caught.value.code == 1
    assert "on PostgreSQL and MySQL the limit is 255." in main_log.text
    assert ("OIDC_ISSUER" if source == "issuer" else "Role name") in main_log.text
    assert name not in main_log.text
