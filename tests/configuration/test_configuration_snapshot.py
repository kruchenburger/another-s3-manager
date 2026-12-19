"""What one operation sees of the configuration, and where the operations begin (ASM-14)."""

import asyncio
import contextvars
import json
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from threading import Event

import pytest
from tests.configuration.stored_config import DatabaseStore, FileStore, write_rows
from tests.settings_store import save_config
from tests.test_web_user_lifecycle import authenticate

from another_s3_manager import access, config, configuration, mcp_server
from another_s3_manager.access import users

SETTINGS = {"roles": [{"name": "Default", "type": "default"}], "max_file_size": 1000}
UNAVAILABLE = "Configuration is temporarily unavailable. Try again after the operator restores it."


@pytest.fixture
def stored(monkeypatch):
    return DatabaseStore(monkeypatch, SETTINGS)


@pytest.fixture
def filed(monkeypatch):
    return FileStore(monkeypatch, SETTINGS)


def size(**options):
    return config.load_config(**options)["max_file_size"]


def confirm(snapshot):
    with users.write_scope(snapshot):
        pass


# --- The stored configuration ---


def test_an_operation_sees_one_generation_until_it_asks_again(stored):
    with config.operation():
        assert size() == 1000
        stored.change(max_file_size=2000)
        assert size() == 1000
        assert size(force_reload=True) == 2000
        assert size() == 2000
    stored.change(max_file_size=3000)
    assert size() == 3000


def test_without_an_operation_every_load_is_current(stored):
    assert size() == 1000
    stored.change(max_file_size=2000)
    assert size() == 2000


def test_a_refused_write_moves_its_operation_on(stored):
    with config.operation():
        seen = config.load_config()
        confirm(seen)
        stored.change(max_file_size=2000)
        with pytest.raises(access.ConfigurationChanged):
            confirm(seen)
        assert size() == 2000


def test_a_publication_moves_its_own_operation_on(stored):
    boss = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    with config.operation():
        payload = {**config.load_config(), "max_file_size": 2000}
        stored.authority.publish_web(payload, actor=boss, expected_generation=1)
        assert size() == 2000


def test_a_nested_operation_is_its_own(stored):
    with config.operation():
        assert size() == 1000
        stored.change(max_file_size=2000)
        with config.operation():
            assert size() == 2000
        assert size() == 1000


def test_a_closed_operation_pins_nothing_in_a_copied_context(stored):
    """An MCP session task keeps the context of the request that started it."""
    with config.operation():
        assert size() == 1000
        kept = contextvars.copy_context()
    stored.change(max_file_size=2000)
    assert kept.run(size) == 2000


def test_clients_are_cleared_once_per_generation(stored):
    config.load_config()
    cleared = len(stored.clears)
    config.load_config(force_reload=True)
    assert len(stored.clears) == cleared
    stored.change(max_file_size=2000)
    config.load_config()
    config.load_config()
    assert len(stored.clears) == cleared + 1


@pytest.mark.parametrize("activated", [True, False])
def test_an_overtaken_reader_never_installs_its_older_generation(stored, monkeypatch, activated):
    boss = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    authority, entered, release = stored.authority, Event(), Event()
    install, clear = authority._install, authority._clear_clients

    def gated(loaded):
        if loaded.generation == 1:
            entered.set()
            assert release.wait(10)
        install(loaded)

    def broken():
        raise RuntimeError

    monkeypatch.setattr(authority, "_install", gated)
    with ThreadPoolExecutor(max_workers=1) as pool:
        reader = pool.submit(config.load_config)
        try:
            assert entered.wait(10)
            if not activated:
                monkeypatch.setattr(authority, "_clear_clients", broken)
            authority.publish_web({**SETTINGS, "max_file_size": 2000}, actor=boss, expected_generation=1)
            monkeypatch.setattr(authority, "_clear_clients", clear)
            cleared = len(stored.clears)
        finally:
            release.set()
        assert reader.result(10).authority == ("database", 1)
    assert len(stored.clears) == cleared
    assert (authority._current.generation if authority._current else None) == (2 if activated else None)
    assert config.load_config()["max_file_size"] == 2000


def test_a_snapshot_is_private_and_its_copies_are_still_checked(stored):
    first = config.load_config()
    first["roles"].clear()
    assert config.load_config()["roles"] == SETTINGS["roles"]
    copied = deepcopy(first)
    assert copied.authority == first.authority == ("database", 1)
    stored.change(max_file_size=2000)
    with pytest.raises(access.ConfigurationChanged):
        confirm(copied)


# --- The managed file ---


def test_a_file_edit_is_visible_inside_an_operation(filed):
    """As in 1.8.0: pinning the file would delay a revocation."""
    with config.operation():
        assert size() == 1000
        config.CONFIG_FILE.write_text(json.dumps({**SETTINGS, "max_file_size": 22222}), encoding="utf-8")
        assert size() == 22222


def test_only_changed_file_content_is_another_configuration(filed):
    seen = config.load_config()
    assert config.load_config(force_reload=True).authority == seen.authority
    content = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
    config.CONFIG_FILE.write_text(json.dumps(content, indent=7), encoding="utf-8")
    assert config.load_config(force_reload=True).authority == seen.authority
    confirm(seen)
    config.CONFIG_FILE.write_text(json.dumps({**content, "max_file_size": 2000}), encoding="utf-8")
    current = config.load_config()
    assert current.authority.mode == "managed" and current.authority.value > seen.authority.value
    confirm(current)
    with pytest.raises(access.ConfigurationChanged):
        confirm(seen)


def test_the_log_names_a_file_that_stopped_being_usable(filed, caplog):
    config.load_config()
    config.CONFIG_FILE.write_text("{broken", encoding="utf-8")
    with pytest.raises(configuration.ConfigInvalid) as error:
        config.load_config()
    assert f"The managed configuration file {config.CONFIG_FILE} can't be used" in caplog.text
    assert str(error.value) in caplog.text
    assert str(config.CONFIG_FILE) not in error.value.public_message()


def test_a_save_is_another_configuration(filed):
    seen = config.load_config()
    save_config({**seen, "max_file_size": 2000})
    with pytest.raises(access.ConfigurationChanged):
        confirm(seen)
    confirm(config.load_config())


# --- Where operations begin ---


def test_one_http_request_is_one_operation(app_client, stored):
    from another_s3_manager import main

    seen = []

    async def endpoint(_scope, _receive, _send):
        seen.append(size())
        stored.change(max_file_size=2000)
        # A worker thread gets a copy of the request's context.
        seen.append(await asyncio.to_thread(size))

    wrapped = main._ConfigurationOperation(endpoint)
    asyncio.run(wrapped({"type": "http"}, None, None))
    assert seen == [1000, 1000] and size() == 2000


@pytest.mark.sqlite_only
def test_the_operation_covers_every_guard_and_middleware(app_client):
    from another_s3_manager import main

    names = [middleware.cls.__name__ for middleware in main.app.user_middleware]
    assert names[:2] == ["BasePathMiddleware", "_ConfigurationOperation"]


def test_one_tool_call_is_one_operation(stored):
    with mcp_server._tool_call("list_roles"):
        assert size() == 1000
        stored.change(max_file_size=2000)
        assert size() == 1000
    assert size() == 2000


def test_an_unusable_stored_configuration_is_a_503(app_client, stored):
    boss = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    headers = authenticate(app_client, boss)
    assert app_client.get("/api/config", headers=headers).status_code == 200
    write_rows("{broken", generation=2)
    response = app_client.get("/api/config", headers=headers)
    assert response.status_code == 503
    assert response.json()["detail"] == {"code": "CONFIG_UNAVAILABLE", "message": UNAVAILABLE}


@pytest.mark.sqlite_only
@pytest.mark.parametrize(
    "error,code,message",
    [
        (
            configuration.ConfigInvalid("reason"),
            "CONFIG_INVALID",
            "Configuration is invalid and was not applied: reason.",
        ),
        (configuration.ConfigUnavailable("reason"), "CONFIG_UNAVAILABLE", UNAVAILABLE),
        (
            access.ConfigurationChanged(),
            "CONFIG_UNAVAILABLE",
            "The configuration is being changed. Try again in a moment.",
        ),
    ],
)
def test_tools_answer_with_the_code_of_the_error(error, code, message):
    answer = mcp_server._unexpected_tool_error("list_roles", error)
    assert (answer.code, answer.message) == (code, message)
    with pytest.raises(type(error)):
        config.reraise_config_invalid(error)
