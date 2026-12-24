"""The `asm config` commands: grammar, exit codes, prompts, texts and what they store (ASM-14)."""

import builtins
import http.server
import io
import json
import logging
import os
import shlex
import socket
import sys
import threading
import time
from copy import deepcopy
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from another_s3_manager import cli, config, constants, control_record, database, schema, storage
from another_s3_manager.access import users
from another_s3_manager.configuration import document, protection
from another_s3_manager.database import session_scope
from another_s3_manager.models import AppConfig
from tests.configuration.stored_config import DatabaseStore, rows, write_rows
from tests.configuration.test_configuration_protection import (
    APPROVAL_TAG,
    KEY_1,
    KEY_2,
    PINNED,
    SECRET,
    SECRET_TOKEN,
    VAULT,
    envelope,
)
from tests.configuration.test_configuration_publisher import failing_commit, failing_prune, failing_statement
from tests.test_config_auth import REFUSED_AUTH

DEFAULT = {"name": "Default", "type": "default"}
TEAM = {"name": "Team", "type": "default"}
KEYED = {"name": "Keyed", "type": "credentials", "access_key_id": "AKIA" + "A" * 16}
MANAGED = control_record.ControlRecord("managed", control_record.FRESH).dump()

UNINITIALIZED = (
    "No configuration is recorded yet: ASM records one when it starts. Start ASM once, then run the command again. "
    "Nothing was changed."
)
OPERATOR_FILE = "Configuration is managed by the operator's file. Change that file to update settings."
NEEDS_TTY = "confirmation requires a TTY or --yes"


@pytest.fixture(autouse=True)
def installed_database(monkeypatch, tmp_path):
    """A stopped installation: the schema at head and a control row, no configuration in it."""
    monkeypatch.delenv("ASM_CONFIG_KEY", raising=False)
    monkeypatch.delenv("ASM_CONFIG_KEY_FILE", raising=False)
    if database.get_engine().dialect.name == "sqlite":
        database.reset_engine_for_tests()
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'installed.db'}")
        schema.ensure_schema()


@pytest.fixture
def run(capsys, monkeypatch):
    """Run one command. Without `answer` there is no terminal; `answer` is what the operator types."""

    def execute(*args, code=0, answer=None, stdin=b"", before_answer=None):
        prompts = []

        def ask(question):
            prompts.append(question)
            if before_answer:
                before_answer()
            return answer

        terminal = SimpleNamespace(isatty=lambda: answer is not None, buffer=io.BytesIO(stdin))
        monkeypatch.setattr(sys, "stdin", terminal)
        monkeypatch.setattr(builtins, "input", ask)
        capsys.readouterr()
        try:
            actual = cli.main([str(arg) for arg in args])
        except SystemExit as error:
            actual = error.code
        out, err = capsys.readouterr()
        assert actual == code, (out, err)
        assert SECRET not in out + err and KEY_1 not in out + err and KEY_2 not in out + err
        return SimpleNamespace(out=out, err=err, lines=out.splitlines(), prompts=prompts)

    return execute


@pytest.fixture
def write(tmp_path):
    def build(value, name="input.json"):
        path = tmp_path / name
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
        return path

    return build


def settings(*roles, **values):
    return {"schema_version": 2, "roles": list(roles), **values}


def store(*roles, generation=3, **values):
    write_rows(document.StoredDocument({"roles": deepcopy(list(roles)), **values}), generation=generation)


def store_pinned(monkeypatch, key=KEY_1, *, generation=3, sse_roles=None):
    stored = deepcopy(PINNED)
    if sse_roles is not None:
        stored["protection"]["sse_roles"] = sse_roles
    write_rows(json.dumps(stored), generation=generation)
    if key is not None:
        monkeypatch.setenv("ASM_CONFIG_KEY", key)


def table():
    """Every byte of the configuration rows: the proof that a refusal changed nothing."""
    with session_scope() as session:
        found = session.scalars(select(AppConfig).order_by(AppConfig.id)).all()
        return [(row.id, row.generation, row.control, row.document, row.updated_by) for row in found]


def stored_document():
    return json.loads(rows()[2])


def stored_roles():
    return {role["name"]: role for role in stored_document()["config"]["roles"]}


def member(*roles, default=None):
    users.create_user("member", "hash", allowed_roles=list(roles), must_change_password=False)
    if default is not None:
        users.update_user("member", default_role=default)


# --- Grammar ---


@pytest.mark.sqlite_only
@pytest.mark.parametrize(
    "args,message",
    [
        (["config"], "the following arguments are required"),
        (["config", "status", "--js"], "unrecognized arguments"),
        (["config", "validate"], "--from"),
        (["config", "export"], "--output"),
        (["config", "export", "--output", "x", "--resolve-references"], "needs --include-secrets"),
        (["config", "export", "--output", "x", "--include-secrets"], NEEDS_TTY),
        (
            ["config", "apply", "--from", "x", "--yes"],
            "Use --if-generation with the inspected generation, or --force for an unconditional apply.",
        ),
        (["config", "apply", "--from", "x", "--force", "--if-generation", "1", "--yes"], "not allowed with"),
        (["config", "apply", "--from", "x", "--if-generation", "x", "--yes"], "expected a generation number"),
        (["config", "apply", "--from", "x", "--force", "--endpoint-default", "open"], "invalid choice"),
        (["config", "apply", "--from", "x", "--force"], NEEDS_TTY),
        (["config", "set", "/mcp_oauth", "--yes"], "--value-json"),
        (["config", "set", "/max_file_size", "--value-json", "x", "--yes"], "PATH must be one of: /mcp_oauth, "),
        (["config", "set", "/mcp_oauth/other", "--value-json", "x", "--yes"], "PATH must be one of: /mcp_oauth, "),
        (["config", "set", "/mcp_oauth", "--value-json", "-"], "--value-json - requires --yes"),
        (["config", "set", "/mcp_oauth", "--value-json", "x"], NEEDS_TTY),
        (["config", "approve-sse", "Vault", "--yes"], "--endpoint"),
        (["config", "approve-sse", "Vault", "--endpoint", "aws"], NEEDS_TTY),
        (["config", "switch-mode", "file", "--from", "x", "--yes"], "invalid choice"),
        (["config", "switch-mode", "managed", "--from", "x"], NEEDS_TTY),
        (["config", "rekey"], NEEDS_TTY),
        (["config", "recover"], NEEDS_TTY),
        (["config", "prepare-rollback", "--to", "1.7", "--output", "x", "--yes"], "invalid choice"),
        (["config", "prepare-rollback", "--to", "1.8", "--output", "x"], NEEDS_TTY),
        (["db", "downgrade", "--to", "c180a001", "--if-generation", "1", "--yes"], "needs --config-file"),
    ],
)
def test_a_wrong_command_exits_2_before_anything_is_read(run, args, message):
    result = run(*args, code=2)
    assert message in result.err and not result.out and not result.prompts


@pytest.mark.sqlite_only
def test_a_credential_typed_as_an_argument_is_never_echoed(run, tmp_path):
    assert "MARK" not in run("config", "set", "/mcp_oauth", "--value-json", "x", "--yes", "MARK", code=2).err
    failed = run("config", "set", "/mcp_oauth", "--value-json", tmp_path / "MARK", "--yes", code=1)
    assert failed.err.startswith("Cannot read the --value-json file (") and "MARK" not in failed.err


# --- What these commands refuse ---


def change_commands(write):
    source = write(settings(DEFAULT))
    return [
        ("apply", "--from", source, "--force", "--yes"),
        ("set", "/mcp_oauth", "--value-json", write({}, "value.json"), "--yes"),
        ("approve-sse", "Vault", "--endpoint", "aws", "--yes"),
        ("rekey", "--yes"),
        ("recover", "--yes"),
    ]


def test_nothing_changes_before_a_start_recorded_the_authority(run, write, tmp_path):
    before, file_before = table(), config.CONFIG_FILE.read_bytes()
    assert [row[0] for row in before] == [0]
    for command in change_commands(write):
        refused = run("config", *command, code=1)
        assert (refused.out, refused.err.rstrip()) == ("", UNINITIALIZED)
    for mode in ("database", "managed"):
        refused = run("config", "switch-mode", mode, "--from", config.CONFIG_FILE, "--yes", code=1)
        assert refused.err.rstrip() == UNINITIALIZED
    output = tmp_path / "rollback.json"
    refused = run("config", "prepare-rollback", "--to", "1.8", "--output", output, "--yes", code=1)
    assert "There is nothing to prepare." in refused.err and not output.exists()
    assert table() == before and config.CONFIG_FILE.read_bytes() == file_before
    assert not (tmp_path / "data" / protection.DEFAULT_KEY_FILE_NAME).exists()


@pytest.mark.parametrize(
    "origin,policy", [(control_record.FRESH, "strict"), (control_record.LEGACY_DATABASE, "compatible")]
)
def test_looking_works_before_a_start_recorded_the_authority(run, tmp_path, origin, policy):
    with database.session_scope() as session:
        session.get(AppConfig, 0).control = control_record.new(origin).dump()
    status = json.loads(run("config", "status", "--json").out)
    assert (status["mode"], status["generation"]) == ("uninitialized", "0")
    assert status["endpoint_policy"]["effective"] == policy
    output = tmp_path / "export.json"
    run("config", "export", "--output", output)
    assert document.parse_interchange(output.read_bytes()).config["roles"][0]["name"] == "Default"


@pytest.mark.parametrize("version,meaning", [({}, None), ({"schema_version": 2}, [])], ids=["plain", "versioned"])
def test_an_empty_bucket_list_of_the_file_is_exported_with_its_meaning(run, tmp_path, version, meaning):
    """Every bucket in a 1.x file, no buckets in a schema-2 file: as the first start would read it."""
    config.CONFIG_FILE.write_text(json.dumps({**version, "roles": [{**TEAM, "allowed_buckets": []}]}))
    redacted, full = tmp_path / "redacted.json", tmp_path / "full.json"
    run("config", "export", "--output", redacted)
    run("config", "export", "--output", full, "--include-secrets", "--yes")
    for path in (redacted, full):
        assert json.loads(path.read_text(encoding="utf-8"))["roles"] == [{**TEAM, "allowed_buckets": meaning}]


def test_the_console_and_the_web_download_write_the_same_export(run, tmp_path, monkeypatch):
    """Also with a role that holds what no document may hold."""
    damaged = {**TEAM, "name": "Damaged", "sse_approved": True, "region": {"encrypted": {"token": "lost"}}}
    stored = deepcopy(PINNED)
    stored["config"]["roles"].append(damaged)
    DatabaseStore(monkeypatch, {"roles": [DEFAULT]})
    write_rows(json.dumps(stored), generation=2)
    output = tmp_path / "export.json"
    run("config", "export", "--output", output)
    text = output.read_text(encoding="utf-8")
    assert text == config.redacted_export()
    roles = {role["name"]: role for role in json.loads(text)["roles"]}
    assert roles["Damaged"] == {**TEAM, "name": "Damaged"} and roles["Keys"]["sse_kms_key_id_set"] is True


def test_managed_settings_change_only_in_their_file(run, write):
    write_rows(None, generation=4, control=MANAGED)
    before = table()
    for command in change_commands(write):
        assert run("config", *command, code=1).err.rstrip() == OPERATOR_FILE
    assert table() == before


@pytest.mark.sqlite_only
def test_a_missing_database_is_not_created(run, monkeypatch, tmp_path):
    database.reset_engine_for_tests()
    path = tmp_path / "missing" / "asm.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{path}")
    refused = run("config", "status", code=1)
    assert refused.err.rstrip() == "The database is not initialised. Start ASM, or run asm db migrate."
    assert not path.parent.exists()


# --- status while ASM starts ---

BEHIND = (
    "The database schema is at c180a001. ASM upgrades it when it starts, so it may still be starting: "
    "asm config status --wait waits for it. If ASM is not running, start it; if it stops, its log says why."
)
NOT_MIGRATING = (
    "The database schema is at c180a001 and ASM_DB_MIGRATE_ON_START is false. Stop ASM and run: asm db migrate"
)


@pytest.fixture
def behind(request):
    """A schema that is behind, in a database of the test's own: the server's shared one stays at head."""
    if database.get_engine().dialect.name != "sqlite":
        request.getfixturevalue("disposable_database")
        schema.ensure_schema()
    schema.downgrade_schema("c180a001")


def revision():
    return schema.database_status().revision


def test_a_schema_behind_says_that_asm_may_still_be_starting(run, behind):
    for command in (("status",), ("export", "--output", "unused.json")):
        assert run("config", *command, code=1).err.rstrip() == BEHIND
    assert revision() == "c180a001"


@pytest.mark.parametrize(
    ("setting", "message"),
    [("false", NOT_MIGRATING), ("no", "ASM_DB_MIGRATE_ON_START must be true or false.")],
)
def test_a_schema_behind_follows_the_migration_setting(run, behind, monkeypatch, setting, message):
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", setting)
    assert run("config", "status", code=1).err.rstrip() == message
    assert revision() == "c180a001"


class _Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.paths.append(self.path)
        self.send_response(self.server.answers.pop(0))
        self.send_header("Location", "/elsewhere")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def port(monkeypatch):
    """A free port that nothing listens on yet, configured as the server's."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        number = probe.getsockname()[1]
    monkeypatch.setenv("PORT", str(number))
    monkeypatch.delenv("UVICORN_HOST", raising=False)
    return number


def test_wait_asks_health_until_it_answers_200(run, monkeypatch, port):
    """Refused, then 503, then a redirect it does not follow, then 200; a proxy in the environment is ignored."""
    store(DEFAULT)
    for name in ("HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    servers = []

    def sleep(_seconds):
        if not servers:
            server = http.server.HTTPServer(("127.0.0.1", port), _Health)
            server.answers, server.paths = [503, 302, 200], []
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)

    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=time.monotonic, sleep=sleep))
    try:
        result = run("config", "status", "--json", "--wait", "60")
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
    assert servers[0].paths == ["/health"] * 3
    assert json.loads(result.out)["mode"] == "database"
    assert result.err.rstrip() == "Waiting for ASM to finish starting."


@pytest.mark.parametrize("listening", [False, True], ids=["refused", "never-answers"])
def test_wait_gives_up_at_its_deadline_without_touching_the_database(run, monkeypatch, port, listening):
    def forbidden(*args, **kwargs):
        raise AssertionError("--wait must not open the database")

    for name in ("get_engine", "sqlite_reader", "server_reader", "migration_connection"):
        monkeypatch.setattr(database, name, forbidden)
    with socket.socket() as silent:
        if listening:  # The connection is accepted by the system and never answered.
            silent.bind(("127.0.0.1", port))
            silent.listen()
        started = time.monotonic()
        result = run("config", "status", "--json", "--wait", "2", code=3)
    assert 2 <= time.monotonic() - started < 4.5
    assert result.out == ""
    assert result.err.rstrip().splitlines()[-1] == (
        f"ASM did not answer within 2 s (GET /health on 127.0.0.1, port {port}). Check its log. --wait asks the "
        "ASM of its own container: run this command in the container where ASM runs."
    )


@pytest.mark.parametrize(
    ("host", "reached"),
    [(None, "127.0.0.1"), ("0.0.0.0", "127.0.0.1"), ("::", "::1"), ("10.0.0.7", "10.0.0.7")],
)
def test_wait_asks_where_the_server_listens(monkeypatch, host, reached):
    monkeypatch.delenv("PORT", raising=False)
    if host is None:
        monkeypatch.delenv("UVICORN_HOST", raising=False)
    else:
        monkeypatch.setenv("UVICORN_HOST", host)
    assert constants.local_server_address() == (reached, 8080)


def test_ctrl_c_ends_the_wait_without_a_traceback(run, monkeypatch):
    def interrupted(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_answers", interrupted)
    result = run("config", "status", "--json", "--wait", code=130)
    assert result.out == ""
    assert result.err == "Stopped waiting. ASM was not touched.\n"


@pytest.mark.parametrize("seconds", ["0", "-1", "soon", "1.5"])
def test_wait_takes_whole_seconds(run, seconds):
    assert "--wait" in run("config", "status", f"--wait={seconds}", code=2).err


def test_an_unusable_stored_configuration_has_no_fallback(run):
    write_rows("{}", generation=3)
    assert run("config", "status", code=1).err.startswith("The configuration is not usable: stored document: ")


# --- status ---


def test_status_shows_the_mode_key_roles_and_endpoint_policy(run, monkeypatch):
    store_pinned(monkeypatch)
    monkeypatch.setenv("ASM_SSE_KEY_VAULT", "k" * 32)
    ignored = f"{config.CONFIG_FILE} is ignored: the database holds the configuration."
    result = run("config", "status", "--json")
    assert json.loads(result.out) == {
        "mode": "database",
        "generation": "3",
        "key": {"state": "available", "source": "ASM_CONFIG_KEY"},
        "unavailable_roles": [],
        "sse_roles": [{"role": "Vault", "endpoint": "https://s3.example.com", "trust": "approval", "approved": True}],
        "warnings": [ignored],
        "endpoint_policy": {
            "effective": "compatible",
            "source": "upgrade",
            "allowed_origins": [],
            "retained_compatibility": "valid",
        },
    }
    result = run("config", "status")
    assert result.lines == [
        "mode:             database",
        "generation:       3",
        "key:              available (ASM_CONFIG_KEY)",
        "endpoint policy:  compatible (upgrade)",
        "upgrade access to private endpoints: valid",
        "SSE-C role:       Vault (approved)",
        "                  endpoint https://s3.example.com",
    ]
    assert result.err == f"Warning: {ignored}\n"


def test_status_with_the_wrong_key(run, monkeypatch):
    store_pinned(monkeypatch, KEY_2)
    status = json.loads(run("config", "status", "--json").out)
    assert status["key"]["state"] == "mismatch"
    assert {role["role"]: role["code"] for role in status["unavailable_roles"]} == {
        "Vault": "ROLE_CREDENTIAL_UNAVAILABLE",
        "Keys": "ROLE_CREDENTIAL_UNAVAILABLE",
    }
    # An exception that can't be verified is no exception.
    policy = status["endpoint_policy"]
    assert (policy["effective"], policy["retained_compatibility"]) == ("strict", "invalid")


def test_status_in_managed_mode_names_a_broken_file(run):
    write_rows(None, generation=4, control=MANAGED)
    config.CONFIG_FILE.unlink()
    status = json.loads(run("config", "status", "--json").out)
    assert status["mode"] == "managed"
    assert status["warnings"] == [
        "The managed file can't be used: Managed mode requires a readable configuration file."
    ]


def test_status_in_managed_mode_names_its_sse_roles(run):
    """Before the customer key is installed: the operator checks where it would go."""
    write_rows(None, generation=4, control=MANAGED)
    config.CONFIG_FILE.write_text(json.dumps(settings({**VAULT, "secret_access_key": SECRET}, DEFAULT)))
    status = json.loads(run("config", "status", "--json").out)
    assert status["sse_roles"] == [
        {"role": "Vault", "endpoint": "https://s3.example.com", "trust": "managed-file", "approved": None}
    ]
    assert status["warnings"] == [] and status["unavailable_roles"] == []
    lines = run("config", "status").lines
    assert "SSE-C role:       Vault (trusted by the managed file)" in lines
    assert "                  endpoint https://s3.example.com" in lines


# --- validate ---


def test_validate_shows_the_change_and_writes_nothing(run, write):
    store(DEFAULT, TEAM)
    member("Team", default="Team")
    before = table()
    result = run("config", "validate", "--from", write(settings(DEFAULT)))
    assert "Roles removed:    Team" in result.lines
    assert "Access removed:   Team: 1 grants, 1 default roles" in result.lines
    assert result.lines[-1] == "The configuration file is valid."
    assert table() == before


@pytest.mark.parametrize(
    "text,options,message",
    [
        ('{"schema_version": 2, "roles": [], "roles": []}', (), "an object repeats a key"),
        ('{"schema_version": 3, "roles": []}', (), "schema_version must be 2"),
        ('{"roles": []}', (), "Pass --legacy to confirm that."),
        ('{"schema_version": 2, "roles": [], "mcp_enabled": "no"}', (), "mcp_enabled must be boolean"),
        ('{"schema_version": 2, "roles": [], "max_file_size": 512}', (), "max_file_size must be at least 1024"),
        ('{"roles": [], "move_max_objects": 0}', ("--legacy",), "move_max_objects has a value that ASM 1.8"),
        ('{"schema_version": 2, "roles": []}', ("--legacy",), "Run the command without --legacy."),
        (
            '{"schema_version": 2, "roles": [{"name": "a", "type": "default", "description": "${HOME}"}]}',
            (),
            "This file contains environment references. Select managed mode, or explicitly export resolved "
            "credentials before importing it.",
        ),
        (
            '{"schema_version": 2, "roles": [{"name": "a", "type": "credentials", "access_key_id": "${ASM_NOT_SET}"}]}',
            ("--managed",),
            "roles[0].access_key_id: ASM_NOT_SET is not set in the environment",
        ),
        ('{"schema_version": 2, "redacted": true, "roles": []}', ("--managed",), "This is a redacted export"),
        ('{"schema_version": 2, "roles": [{"name": "a", "type": "other"}]}', (), "Unknown role type"),
    ],
    ids=[
        "duplicate",
        "version",
        "legacy",
        "setting",
        "small-limit",
        "unusable-1x-setting",
        "not-legacy",
        "reference",
        "missing-variable",
        "redacted",
        "role",
    ],
)
def test_validate_refuses(run, write, text, options, message):
    result = run("config", "validate", "--from", write(text), *options, code=1)
    assert message in result.err and not result.out


@pytest.mark.parametrize("auth,detail", REFUSED_AUTH)
@pytest.mark.parametrize("command", ["validate", "apply"])
def test_refused_auth_names_the_reason_and_writes_nothing(run, write, command, auth, detail):
    store(DEFAULT)
    before = table()
    options = ("--if-generation", 3, "--yes") if command == "apply" else ()
    result = run("config", command, "--from", write(settings(DEFAULT, auth=auth)), *options, code=1)
    assert result.err.strip() == f"Configuration refused: {detail.rstrip('.')}."
    assert "canary" not in result.out + result.err
    assert table() == before


def test_validate_reads_a_1x_file(run, write):
    source = write({"roles": [{**TEAM, "allowed_buckets": []}]})
    assert "Roles added:      Team" in run("config", "validate", "--from", source, "--legacy").lines


@pytest.mark.parametrize("options", [("--legacy",), ("--legacy", "--managed")], ids=["apply", "managed"])
def test_validate_names_the_settings_of_a_1x_file_that_work_differently_than_written(run, write, options):
    source = write({"roles": [TEAM], "max_file_size": 512, "max_client_load": "300000"})
    result = run("config", "validate", "--from", source, *options)
    assert result.err == "Warning: max_client_load is 300000, as ASM 1.8 used it. The file has another value or none.\n"
    assert result.lines[-1] == "The configuration file is valid."


# --- apply ---


def test_apply_keeps_the_values_a_1x_file_had_in_1_8(run, write, tmp_path):
    store(TEAM)
    source = write(
        {"roles": [TEAM], "max_file_size": "512", "mcp_list_page_size": 20_000, "presigned_url_max_ttl": 600}
    )
    result = run("config", "apply", "--from", source, "--legacy", "--if-generation", 3, "--yes")
    assert "Warning: max_file_size is 512, as ASM 1.8 used it. The file has another value or none." in result.err
    stored = stored_document()["config"]
    assert (stored["max_file_size"], stored["mcp_list_page_size"]) == (512, 20_000)
    assert (stored["presigned_url_default_ttl"], stored["presigned_url_max_ttl"]) == (600, 600)
    # What is stored may come back through an export.
    exported = tmp_path / "exported.json"
    run("config", "export", "--output", exported, "--include-secrets", "--yes")
    run("config", "apply", "--from", exported, "--if-generation", 4, "--yes")
    assert stored_document()["config"]["max_file_size"] == 512


def test_writing_a_default_down_is_no_changed_setting(run, write):
    store(TEAM)
    same = run("config", "validate", "--from", write(settings(TEAM, disable_deletion=False)))
    assert "disable_deletion" not in same.out
    changed = run("config", "validate", "--from", write(settings(TEAM, disable_deletion=True)))
    assert any(line.startswith("Settings changed:") and line.endswith(" disable_deletion") for line in changed.lines)


def test_a_changed_sso_policy_is_listed_as_an_operator_setting(run, write):
    store(TEAM)
    auth = {
        "local_login": "admins",
        "oidc": {"role_mapping": {"rules": [{"claim": "sub", "value": "a", "admit": True}]}},
    }
    result = run("config", "validate", "--from", write(settings(TEAM, auth=auth)))
    assert [line for line in result.lines if line.startswith("Operator setting:")] == [
        "Operator setting: auth.local_login",
        "Operator setting: auth.oidc.role_mapping",
    ]


def test_apply_keeps_the_secrets_that_a_redacted_export_leaves_out(run, write, tmp_path, monkeypatch):
    store_pinned(monkeypatch)
    exported = tmp_path / "redacted.json"
    run("config", "export", "--output", exported)
    edited = json.loads(exported.read_text(encoding="utf-8"))
    assert edited["redacted"] is True and edited["roles"][1]["sse_kms_key_id_set"] is True
    edited["roles"][0]["description"] = "edited"
    source = write(edited)
    result = run("config", "apply", "--from", source, "--if-generation", 3, answer="y")
    assert result.prompts == ["Apply this configuration and the listed access changes? [y/N] "]
    assert "Vault" in next(line for line in result.lines if line.startswith("Roles changed:"))
    assert "Secret:           Vault.secret_access_key kept" in result.lines
    assert "Secret:           Keys.sse_kms_key_id kept" in result.lines
    assert "Expected generation: 3" in result.lines
    assert result.lines[-1] == "Stored configuration generation 4."
    assert "Not approved" not in result.out and "default key" not in result.err
    before = {role["name"]: role for role in PINNED["config"]["roles"]}
    after = stored_roles()
    assert after["Vault"] == {**before["Vault"], "description": "edited"}
    assert after["Keys"]["sse_kms_key_id"] == before["Keys"]["sse_kms_key_id"]
    assert stored_document()["protection"] == PINNED["protection"]
    assert rows()[0] == rows()[1] == (4, "console")
    # The same file again changes nothing.
    again = run("config", "apply", "--from", source, "--force", "--yes")
    assert "Unconditional apply (--force). The stored generation is 4." in again.lines
    assert again.lines[-1] == "Nothing to change. The configuration stays at generation 4."


def test_a_redacted_export_for_another_instance_warns_about_the_kms_key(run, write):
    store(DEFAULT)
    kms = {"name": "Keys", "type": "default", "sse_type": "SSE-KMS", "sse_kms_key_id_set": True}
    result = run("config", "apply", "--from", write(settings(kms, redacted=True)), "--force", "--yes")
    assert "Warning: role 'Keys'" in result.err and "The bucket's default key will be used." in result.err
    assert "sse_kms_key_id" not in stored_roles()["Keys"]


def test_a_new_secret_is_stored_encrypted_and_never_shown(run, write, tmp_path):
    store(DEFAULT)
    source = write(settings(DEFAULT, {**KEYED, "secret_access_key": SECRET}))
    key = tmp_path / "data" / protection.DEFAULT_KEY_FILE_NAME
    cancelled = run("config", "apply", "--from", source, "--if-generation", 3, answer="n", code=1)
    assert cancelled.err.rstrip() == "Operation cancelled."
    assert not key.exists() and rows()[0][0] == 3
    result = run("config", "apply", "--from", source, "--if-generation", 3, "--yes")
    assert "Secret:           Keyed.secret_access_key changed" in result.lines and not result.prompts
    assert key.is_file() and SECRET not in rows()[2]
    ring = protection.read_key_ring(config.configuration_key_source())
    opened, unreadable = protection.open_settings(document.parse_stored(rows()[2]), ring)
    assert opened["roles"][1]["secret_access_key"] == SECRET and not unreadable


def test_a_role_without_any_secret_is_refused(run, write):
    store(DEFAULT)
    before = table()
    refused = run("config", "apply", "--from", write(settings(KEYED)), "--force", "--yes", code=1)
    assert "secret_access_key is required" in refused.err and table() == before


def test_apply_removes_the_access_that_belongs_to_removed_and_new_names(run, write):
    store(DEFAULT, TEAM)
    member("Default", "Team", "New", default="Team")
    result = run("config", "apply", "--from", write(settings(DEFAULT, {**TEAM, "name": "New"})), "--force", "--yes")
    assert "Roles added:      New" in result.lines and "Roles removed:    Team" in result.lines
    assert "Access removed:   New: 1 grants, 0 default roles" in result.lines
    assert "Access removed:   Team: 1 grants, 1 default roles" in result.lines
    user = users.get_user_by_username("member")
    assert (user["allowed_roles"], user["default_role"]) == (["Default"], None)


def test_the_wrong_generation_is_refused(run, write):
    store(DEFAULT)
    before = table()
    refused = run("config", "apply", "--from", write(settings(TEAM)), "--if-generation", 2, "--yes", code=1)
    assert refused.err.rstrip() == (
        "The stored configuration is at generation 3, not at the one this command expects. Inspect it and run the "
        "command again. Nothing was changed."
    )
    assert not refused.out and table() == before


@pytest.mark.parametrize("command", ["apply", "set", "rekey"])
def test_a_change_during_the_confirmation_wins(run, write, monkeypatch, command):
    store_pinned(monkeypatch)
    args = {
        "apply": ("--from", write(settings(DEFAULT)), "--if-generation", 3),
        "set": ("/mcp_oauth/grant_days", "--value-json", write("14", "value.json")),
        "rekey": (),
    }[command]

    def publish():
        store_pinned(monkeypatch, generation=4)

    refused = run("config", command, *args, answer="y", before_answer=publish, code=1)
    assert refused.err.startswith("The stored configuration is at generation 4,") and len(refused.prompts) == 1
    assert rows()[0] == (4, "schema")


def test_strict_endpoints_drop_the_access_kept_by_an_upgrade(run, write, monkeypatch):
    store_pinned(monkeypatch)
    args = ("config", "apply", "--from", write(settings(DEFAULT)), "--force", "--yes")
    assert "Storage endpoint policy: compatible" in run(*args).lines
    assert "Storage endpoint policy: strict" in run(*args, "--endpoint-default", "strict").lines
    assert stored_document()["protection"]["endpoint_exception_tag"] is None
    assert json.loads(run("config", "status", "--json").out)["endpoint_policy"]["effective"] == "strict"


def test_a_running_server_sees_what_the_console_stored(run, write, monkeypatch):
    DatabaseStore(monkeypatch, {"roles": [DEFAULT]})
    assert [role["name"] for role in config.load_config()["roles"]] == ["Default"]
    run("config", "apply", "--from", write(settings(TEAM)), "--if-generation", 1, "--yes")
    assert [role["name"] for role in config.load_config()["roles"]] == ["Team"]


# --- set ---


@pytest.mark.parametrize(
    "path,value,shown",
    [
        ("/mcp_oauth", {"grant_days": 14}, "mcp_oauth.grant_days"),
        ("/mcp_oauth/grant_days", 14, "mcp_oauth.grant_days"),
        (
            "/mcp_oauth/clients",
            [{"id": "adm_editor", "name": "Editor", "redirect_uris": ["http://127.0.0.1/callback"]}],
            "mcp_oauth.clients",
        ),
        ("/auth/oidc/email_linking", True, "auth.oidc.email_linking"),
    ],
    ids=["block", "key", "clients", "email-linking"],
)
def test_set_changes_one_setting(run, write, path, value, shown):
    store(DEFAULT, max_file_size=2048)
    result = run("config", "set", path, "--value-json", write(value), answer="yes")
    assert result.prompts == ["Apply this setting change? [y/N] "]
    assert result.lines == [
        f"Operator setting: {shown}",
        "Expected generation: 3",
        "Stored configuration generation 4.",
    ]
    stored = stored_document()["config"]
    assert (stored["roles"], stored["max_file_size"]) == ([DEFAULT], 2048)
    for key in path.strip("/").split("/"):
        stored = stored[key]
    assert stored == value


def test_set_reads_the_value_from_stdin(run):
    store(DEFAULT, mcp_oauth={"access_token_minutes": 30})
    args = ("config", "set", "/mcp_oauth/grant_days", "--value-json", "-", "--yes")
    run(*args, stdin=b" 14\n")
    assert stored_document()["config"]["mcp_oauth"] == {"access_token_minutes": 30, "grant_days": 14}
    refused = run(*args, "--if-generation", 3, stdin=b"7", code=1)
    assert "at generation 4" in refused.err


@pytest.mark.parametrize(
    "value,message",
    [
        (b"99", "mcp_oauth.grant_days must be an integer from 1 to 30"),
        (b"7 7", "not valid JSON at line 1"),
        (b"", "not valid JSON at line 1"),
        (b'"${DAYS}"', "This file contains environment references."),
    ],
    ids=["range", "trailing", "empty", "reference"],
)
def test_set_refuses_a_wrong_value(run, value, message):
    store(DEFAULT)
    before = table()
    refused = run("config", "set", "/mcp_oauth/grant_days", "--value-json", "-", "--yes", stdin=value, code=1)
    assert message in refused.err and table() == before


# --- approve-sse ---


def test_approval_shows_the_connection_and_signs_exactly_it(run, monkeypatch):
    store_pinned(monkeypatch, sse_roles={})
    assert "SSE-C role:       Vault (not approved)" in run("config", "status").lines
    command = ("config", "approve-sse", "Vault", "--endpoint")
    refused = run(*command, "https://other.example.com", "--yes", code=1)
    assert refused.err.rstrip() == "Configuration refused: the endpoint differs from the stored one."
    result = run(*command, "https://s3.example.com", answer="y")
    assert result.prompts == ["Send the key in ASM_SSE_KEY_VAULT to this endpoint on every request? [y/N] "]
    assert result.lines == [
        "role: Vault",
        "type: s3_compatible",
        "endpoint: https://s3.example.com",
        "access_key_id: example-id",
        "variable: ASM_SSE_KEY_VAULT",
        "Expected generation: 3",
        "Stored configuration generation 4.",
    ]
    assert stored_document()["protection"]["sse_roles"] == {"Vault": APPROVAL_TAG}


@pytest.mark.parametrize("key", [None, KEY_2], ids=["missing", "other"])
def test_approval_needs_the_key(run, monkeypatch, key):
    store_pinned(monkeypatch, key, sse_roles={})
    before = table()
    run("config", "approve-sse", "Vault", "--endpoint", "https://s3.example.com", "--yes", code=1)
    assert table() == before


def test_a_changed_connection_needs_a_new_approval(run, write, monkeypatch):
    store_pinned(monkeypatch)
    moved = {key: value for key, value in VAULT.items() if key != "secret_access_key"}
    moved["endpoint_url"] = "https://s3.example.org"
    result = run("config", "apply", "--from", write(settings(moved)), "--force", "--yes")
    command = "asm config approve-sse Vault --endpoint https://s3.example.org"
    assert f"Not approved:     Vault. To use it: {command}" in result.lines
    assert stored_document()["protection"]["sse_roles"] == {}


def test_the_suggested_approval_is_safe_to_paste(run, write):
    store(DEFAULT)
    name, endpoint = "Team's $(id); vault", "https://s3.example.org/a;b$(id)"
    role = {
        **VAULT,
        "name": name,
        "endpoint_url": endpoint,
        "secret_access_key": SECRET,
        "sse_customer_key_env": storage.sse_key_env_for(name),
    }
    result = run("config", "apply", "--from", write(settings(role)), "--force", "--yes")
    (line,) = [line for line in result.lines if line.startswith("Not approved:")]
    command = shlex.split(line.partition("To use it: ")[2])
    assert command == ["asm", "config", "approve-sse", name, "--endpoint", endpoint]
    run(*command[1:], "--yes")
    assert json.loads(run("config", "status", "--json").out)["sse_roles"][0]["approved"] is True


@pytest.mark.parametrize(
    "endpoint,shown",
    [
        ("https://MARK:MARK@s3.example.com:9000", "https://s3.example.com:9000"),
        ("https://s3.example.com?token=MARK", "https://s3.example.com"),
        ("https://s3.example.com/path#MARK", "https://s3.example.com"),
        ("https://user:MARK/MARK@s3.example.com", "<redacted>"),
    ],
    ids=["userinfo", "query", "fragment", "unescaped"],
)
def test_an_endpoint_with_credentials_is_never_shown_or_approved(run, write, monkeypatch, endpoint, shown):
    """Only a role from before the endpoint rule can hold one."""
    monkeypatch.setenv("ASM_CONFIG_KEY", KEY_1)
    stored = deepcopy(PINNED)
    stored["config"]["roles"][0]["endpoint_url"] = endpoint
    stored["protection"]["sse_roles"] = {}
    write_rows(json.dumps(stored), generation=3)
    before = table()

    def unseen(*args, code=0):
        result = run(*args, code=code)
        assert "MARK" not in result.out + result.err
        return result

    (role,) = json.loads(unseen("config", "status", "--json").out)["sse_roles"]
    assert (role["endpoint"], role["approved"]) == (shown, False)
    assert f"                  endpoint {shown}" in unseen("config", "status").lines
    # Neither the exact value nor the shown one: the endpoint has to be corrected first.
    for typed in (endpoint, shown):
        refused = unseen("config", "approve-sse", "Vault", "--endpoint", typed, "--yes", code=1)
        assert refused.err.rstrip() == (
            "Configuration refused: the role can't be approved until its endpoint_url is corrected: it must be an "
            "http:// or https:// URL with a plain host name or IP address, without credentials, query or fragment."
        )
    unchanged = write(settings(*[role for role in stored["config"]["roles"] if role["name"] == "Plain"]))
    unseen("config", "validate", "--from", unchanged)
    assert table() == before


# --- export ---


def test_exports_are_private_new_files(run, tmp_path, monkeypatch):
    store_pinned(monkeypatch)
    redacted, full = tmp_path / "redacted.json", tmp_path / "full.json"
    result = run("config", "export", "--output", redacted)
    assert result.out == f"Wrote {redacted}.\n" and result.err == "Source generation: 3\n"
    assert SECRET not in redacted.read_text(encoding="utf-8")
    args = ("config", "export", "--output", full, "--include-secrets")
    assert run(*args, answer="", code=1).err.rstrip() == "Operation cancelled."
    assert not full.exists()
    result = run(*args, answer="y")
    assert result.prompts == ["Write the listed credentials in plaintext to the selected file? [y/N] "]
    listed = result.lines[0].removeprefix("Credentials: ").split(", ")
    assert sorted(listed) == ["Keys.sse_kms_key_id", "Vault.secret_access_key"]
    roles = {role["name"]: role for role in json.loads(full.read_text(encoding="utf-8"))["roles"]}
    assert roles["Vault"]["secret_access_key"] == SECRET and SECRET_TOKEN not in str(roles)
    if os.name != "nt":
        assert [path.stat().st_mode & 0o777 for path in (redacted, full)] == [0o600, 0o600]
    before = full.read_bytes()
    refused = run(*args, "--yes", code=1)
    assert refused.err.rstrip() == "The output file already exists. Choose a new file."
    assert full.read_bytes() == before


def test_a_redacted_export_warns_about_credentials_in_an_endpoint(run, tmp_path):
    """The file keeps the stored endpoint, or applying it again would change the role."""
    endpoint = "https://user:MARK@s3.example.com"
    old = {"name": "Old", "type": "s3_compatible", "access_key_id": "x", "endpoint_url": endpoint}
    store(DEFAULT, old, {**old, "name": "Fine", "endpoint_url": "https://s3.example.com/a@b"})
    output = tmp_path / "export.json"
    result = run("config", "export", "--output", output)
    (warning,) = [line for line in result.err.splitlines() if line.startswith("Warning: ")]
    assert warning.startswith("Warning: role 'Old': its endpoint URL contains credentials")
    assert "MARK" not in result.out + result.err
    roles = {role["name"]: role for role in json.loads(output.read_text(encoding="utf-8"))["roles"]}
    assert roles["Old"]["endpoint_url"] == endpoint


def test_a_full_export_without_the_key_writes_nothing(run, tmp_path, monkeypatch):
    store_pinned(monkeypatch, None)
    output = tmp_path / "full.json"
    refused = run("config", "export", "--output", output, "--include-secrets", "--yes", code=1)
    assert refused.err.startswith("These credentials could not be read: ") and not output.exists()


def test_a_managed_export_resolves_references_only_when_asked(run, tmp_path, monkeypatch):
    write_rows(None, generation=4, control=MANAGED)
    monkeypatch.setenv("TEAM_ID", KEYED["access_key_id"])
    monkeypatch.setenv("TEAM_SECRET", SECRET)
    references = {"access_key_id": "${TEAM_ID}", "secret_access_key": "${TEAM_SECRET}"}
    config.CONFIG_FILE.write_text(json.dumps(settings({**KEYED, **references})))
    plain, resolved = tmp_path / "plain.json", tmp_path / "resolved.json"
    run("config", "export", "--output", plain, "--include-secrets", "--yes")
    assert "${TEAM_SECRET}" in plain.read_text() and SECRET not in plain.read_text()
    rollback = tmp_path / "rollback.json"
    for output, command in (
        (resolved, ("export", "--include-secrets", "--resolve-references")),
        (rollback, ("prepare-rollback", "--to", "1.8")),
    ):
        # Named before the question, so also when the answer is no.
        for answer, code in (("n", 1), ("y", 0)):
            result = run("config", *command, "--output", output, answer=answer, code=code)
            assert "Credentials: Keyed.secret_access_key" in result.lines
            (line,) = [line for line in result.lines if line.startswith("Resolved from the environment: ")]
            listed = line.removeprefix("Resolved from the environment: ").split(", ")
            assert sorted(listed) == ["Keyed.access_key_id", "Keyed.secret_access_key"]
            assert "Warning: This export includes credentials resolved from the environment.\n" in result.err
            assert KEYED["access_key_id"] not in result.out + result.err
            assert output.exists() is (answer == "y")
        assert SECRET in output.read_text() and KEYED["access_key_id"] in output.read_text()


# --- switch-mode ---


def test_switching_to_managed_and_back(run, write, monkeypatch):
    store_pinned(monkeypatch)
    member("Vault", "Plain", "Returning", "Dropped", default="Returning")
    monkeypatch.setenv("TEAM_SECRET", SECRET)
    vault = {**VAULT, "secret_access_key": "${TEAM_SECRET}"}
    other = write(settings(vault), "other.json")
    assert "Managed mode reads" in run("config", "switch-mode", "managed", "--from", other, "--yes", code=1).err
    config.CONFIG_FILE.write_text(json.dumps(settings(vault)), encoding="utf-8")
    command = ("config", "switch-mode", "managed", "--from", config.CONFIG_FILE)
    result = run(*command, answer="y")
    assert result.prompts == ["Switch configuration authority to managed with the listed changes? [y/N] "]
    assert "Roles removed:    Keys, Plain" in result.lines
    assert "Secret:           Vault.secret_access_key kept" in result.lines
    assert result.lines[-1] == "Switched to managed mode, generation 4."
    (control,) = table()
    assert control[1] == 4 and control_record.parse(control[2]).mode == "managed"
    assert run(*command, "--yes").out == "The configuration is already in managed mode.\n"

    # Back: references would silently stop working, so the file must hold the secret itself.
    command = ("config", "switch-mode", "database", "--from")
    refused = run(*command, config.CONFIG_FILE, "--yes", code=1)
    assert refused.err.startswith("This file contains environment references.")
    config.CONFIG_FILE.write_text(json.dumps(settings(vault, {**TEAM, "name": "Dropped"})), encoding="utf-8")
    complete = write(settings({**vault, "secret_access_key": SECRET}, {**TEAM, "name": "Returning"}))
    result = run(*command, complete, "--yes")
    assert "Roles added:      Returning" in result.lines and "Roles removed:    Dropped" in result.lines
    assert [line for line in result.lines if line.startswith("Access removed:")] == [
        "Access removed:   Dropped: 1 grants, 0 default roles"
    ]
    assert result.lines[-1] == "Switched to database mode, generation 5."
    assert rows()[0] == rows()[1] == (5, "console")
    assert SECRET not in rows()[2]
    # A new authority approves nothing by itself. Only a name the new file drops loses its grants:
    # a managed file never pruned the unused ones.
    assert stored_document()["protection"]["sse_roles"] == {}
    user = users.get_user_by_username("member")
    assert (user["allowed_roles"], user["default_role"]) == (["Plain", "Returning", "Vault"], "Returning")


def test_a_switch_after_an_import_leaves_a_record_that_still_starts(run):
    """Where the first configuration came from belongs to database mode; a managed record with it is refused."""
    imported = {"kind": "legacy-file", "sha256": "0a" * 32, "retirement": "retired"}
    record = control_record.ControlRecord("database", control_record.LEGACY_DATABASE, imported)
    write_rows(document.StoredDocument({"roles": [TEAM]}), control=record.dump())
    config.CONFIG_FILE.write_text(json.dumps(settings(TEAM)), encoding="utf-8")
    run("config", "switch-mode", "managed", "--from", config.CONFIG_FILE, "--yes")
    (control,) = table()
    assert control_record.parse(control[2]) == control_record.ControlRecord("managed", control_record.LEGACY_DATABASE)
    assert json.loads(run("config", "status", "--json").out)["mode"] == "managed"


@pytest.mark.parametrize("change", ["replaced", "removed"])
@pytest.mark.parametrize("mode", ["managed", "database"])
def test_a_managed_file_changed_during_the_confirmation_stops_the_switch(run, write, mode, change):
    """Towards managed it would be an unreviewed authority; away from it, it decides which grants go."""
    if mode == "managed":
        store(DEFAULT)
    else:
        write_rows(None, generation=4, control=MANAGED)
    member("Team", default="Team")
    config.CONFIG_FILE.write_text(json.dumps(settings(DEFAULT, TEAM)), encoding="utf-8")
    source = config.CONFIG_FILE if mode == "managed" else write(settings(DEFAULT))
    before = table()

    def change_file():
        if change == "removed":
            config.CONFIG_FILE.unlink()
        else:
            config.CONFIG_FILE.write_text(json.dumps(settings(DEFAULT)), encoding="utf-8")

    command = ("config", "switch-mode", mode, "--from", source)
    refused = run(*command, answer="y", before_answer=change_file, code=1)
    assert refused.err.rstrip() == (
        "Managed mode requires a readable configuration file."
        if change == "removed"
        else "The managed configuration file changed since you confirmed. Nothing was changed. Run the command again."
    )
    assert len(refused.prompts) == 1 and table() == before
    user = users.get_user_by_username("member")
    assert (user["allowed_roles"], user["default_role"]) == (["Team"], "Team")


def test_a_managed_switch_is_refused_when_a_role_could_not_be_used(run):
    store(DEFAULT)
    before = table()
    config.CONFIG_FILE.write_text(json.dumps(settings({**KEYED, "secret_access_key": "${ASM_NOT_SET}"})))
    refused = run("config", "switch-mode", "managed", "--from", config.CONFIG_FILE, "--yes", code=1)
    assert "ASM_NOT_SET is not set in the environment" in refused.err and table() == before


@pytest.mark.parametrize(
    "mode,failure",
    [
        ("managed", lambda: failing_statement("DELETE FROM app_config")),
        ("managed", lambda: failing_statement("UPDATE app_config")),
        ("managed", failing_commit),
        ("database", failing_prune),
        ("database", lambda: failing_statement("INSERT INTO app_config")),
        ("database", lambda: failing_statement("UPDATE app_config")),
        ("database", failing_commit),
    ],
    ids=[
        "managed-delete-document",
        "managed-control-after-delete",
        "managed-commit",
        "database-after-prune",
        "database-insert-document",
        "database-control-after-insert",
        "database-commit",
    ],
)
def test_a_database_failure_at_any_step_of_a_switch_changes_nothing(write, caplog, mode, failure):
    """The document, its generation, the grants and the defaults change together or not at all."""
    if mode == "managed":
        store(DEFAULT, TEAM)
        source = config.CONFIG_FILE
    else:
        write_rows(None, generation=3, control=MANAGED)
        source = write(settings(DEFAULT))
    member("Default", "Team", default="Team")
    config.CONFIG_FILE.write_text(json.dumps(settings(DEFAULT, TEAM)), encoding="utf-8")

    def access_of_member():
        user = users.get_user_by_username("member")
        return user["allowed_roles"], user["default_role"]

    before = table()
    console = config.console()
    switch = console.plan_mode(mode, source)
    with failure(), pytest.raises(document.DocumentError) as refused:
        console.switch_mode(switch)
    assert refused.value.code == "CONFIG_SAVE_FAILED"
    assert table() == before and access_of_member() == (["Default", "Team"], "Team")
    assert SECRET not in caplog.text and "Configuration mode switched" not in caplog.text

    # The same switch succeeds when the database is back.
    assert console.switch_mode(switch) == 4
    assert control_record.parse(table()[0][2]).mode == mode
    assert access_of_member() == ((["Default", "Team"], "Team") if mode == "managed" else (["Default"], None))


def test_a_broken_customer_key_costs_only_its_role(run, tmp_path, monkeypatch):
    """An unrelated change is applied; the role keeps what is stored."""
    monkeypatch.setenv("ASM_SSE_KEY_VAULT", "k" * 31)
    store_pinned(monkeypatch)
    before = stored_roles()
    path = tmp_path / "edited.json"
    run("config", "export", "--output", path)
    edited = {**json.loads(path.read_text(encoding="utf-8")), "max_client_load": 77}
    path.write_text(json.dumps(edited), encoding="utf-8")
    run("config", "apply", "--from", path, "--force", "--yes")
    assert stored_document()["config"]["max_client_load"] == 77 and stored_roles() == before
    (broken,) = json.loads(run("config", "status", "--json").out)["unavailable_roles"]
    assert broken["role"] == "Vault" and "exactly 32 bytes" in broken["reason"]


# --- rekey and recover ---


def test_rekey_moves_everything_to_the_first_key(run, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_VAULT", "k" * 32)
    store_pinned(monkeypatch, f"{KEY_2} {KEY_1}")
    result = run("config", "rekey", answer="y")
    assert result.prompts == ["Re-encrypt configuration with the first key in the configured key source? [y/N] "]
    assert result.lines == [
        "Current generation: 3",
        "Unreadable credentials: none",
        "Invalid approvals, kept as they are: none",
        "Stored configuration generation 4.",
    ]
    monkeypatch.setenv("ASM_CONFIG_KEY", KEY_2)
    status = json.loads(run("config", "status", "--json").out)
    assert status["key"]["state"] == "available" and status["unavailable_roles"] == []
    assert status["sse_roles"][0]["approved"] and status["endpoint_policy"]["retained_compatibility"] == "valid"


@pytest.mark.parametrize(
    "command,confirmed,changed,shown",
    [
        ("rekey", f"{KEY_1}\n{KEY_2}", KEY_1, "none"),
        # The lost key is KEY_1. One credential is already readable with the new one.
        ("recover", KEY_2, Fernet.generate_key().decode(), "Keys.sse_kms_key_id"),
    ],
    ids=["rekey", "recover"],
)
def test_a_key_file_changed_during_the_confirmation_stops_key_maintenance(
    run, write, monkeypatch, command, confirmed, changed, shown
):
    """Otherwise more credentials would stay unreadable than the operator agreed to."""
    stored = deepcopy(PINNED)
    second = protection.read_key_ring(protection.KeySource("ASM_CONFIG_KEY", None, value=KEY_2))
    stored["config"]["roles"][0]["secret_access_key"] = protection._seal(second, "Vault", "secret_access_key", SECRET)
    write_rows(json.dumps(stored), generation=3)
    monkeypatch.setenv("ASM_CONFIG_KEY_FILE", str(write(confirmed, "keys")))
    before = table()
    refused = run("config", command, answer="y", before_answer=lambda: write(changed, "keys"), code=1)
    assert f"Unreadable credentials: {shown}" in refused.lines and len(refused.prompts) == 1
    assert refused.err.startswith("The configuration key changed since you confirmed,") and table() == before


def test_recover_starts_over_with_a_new_key(run, tmp_path, monkeypatch):
    store_pinned(monkeypatch)
    refused = run("config", "recover", "--yes", code=1)
    assert refused.err.rstrip() == (
        "Configuration refused: the configuration key opens this configuration; nothing to recover."
    )
    monkeypatch.delenv("ASM_CONFIG_KEY")
    key = tmp_path / "data" / protection.DEFAULT_KEY_FILE_NAME
    assert run("config", "recover", answer="n", code=1).err.rstrip() == "Operation cancelled."
    assert not key.exists() and rows()[0][0] == 3
    result = run("config", "recover", answer="y")
    assert result.prompts == [
        "Start using the new key? The listed credentials stay unavailable until re-entered, and all SSE-C "
        "approvals are removed. [y/N] "
    ]
    assert "SSE-C approvals to remove: Vault" in result.lines
    assert "The upgrade access to private storage endpoints is removed." in result.lines
    assert result.lines[-1] == "Stored configuration generation 4."
    assert key.is_file()
    after = stored_document()["protection"]
    assert (after["sse_roles"], after["endpoint_exception_tag"]) == ({}, None)
    # Nothing that could not be read is thrown away.
    assert stored_roles()["Vault"]["secret_access_key"] == envelope(SECRET_TOKEN)
    assert json.loads(run("config", "status", "--json").out)["key"]["state"] == "available"


@pytest.fixture
def maintenance_log(caplog):
    caplog.set_level(logging.INFO, logger="another_s3_manager")
    # alembic's fileConfig, when the schema was created in this process.
    logging.getLogger("another_s3_manager.configuration.service").disabled = False
    return caplog


def maintenance_events(caplog):
    return [
        record.getMessage()
        for record in caplog.records
        if record.getMessage().startswith("Configuration key maintenance ")
    ]


def test_key_maintenance_logs_one_event_without_protected_values(run, monkeypatch, maintenance_log):
    monkeypatch.setenv("ASM_SSE_KEY_VAULT", "k" * 32)
    store_pinned(monkeypatch, f"{KEY_2} {KEY_1}")
    run("config", "rekey", "--yes")
    monkeypatch.setenv("ASM_CONFIG_KEY", KEY_1)
    run("config", "recover", "--yes")
    run("config", "recover", "--yes", code=1)
    assert maintenance_events(maintenance_log) == [
        "Configuration key maintenance action=rekey generation=4 by=console unreadable_credentials=0 approvals=0 "
        "private_endpoints=0",
        # Both stored credentials and the approval of the Vault role belonged to the other key.
        "Configuration key maintenance action=recover generation=5 by=console unreadable_credentials=2 approvals=1 "
        "private_endpoints=1",
    ]
    for value in (SECRET, SECRET_TOKEN, APPROVAL_TAG, KEY_1, KEY_2):
        assert value not in maintenance_log.text


def test_a_rekey_without_protected_values_logs_no_event(run, monkeypatch, maintenance_log):
    monkeypatch.setenv("ASM_CONFIG_KEY", KEY_1)
    store(DEFAULT)
    run("config", "rekey", "--yes")
    assert maintenance_events(maintenance_log) == [] and table()[0][1] == 3


# --- prepare-rollback ---


def test_rollback_export_is_a_complete_1_8_file(run, tmp_path, monkeypatch):
    store_pinned(monkeypatch)
    output = tmp_path / "rollback.json"
    command = ("config", "prepare-rollback", "--to", "1.8", "--output", output)
    result = run(*command, answer="y")
    assert result.prompts == ["Write a plaintext configuration for ASM 1.8? [y/N] "]
    # The new file alone would make 1.8 look for its database beside it.
    assert result.err == (
        "Source generation: 3\nStart ASM 1.8 with these settings:\n"
        f"S3_FILE_MANAGER_CONFIG={output}\nDATA_DIR={constants.get_data_dir()}\n"
    )
    exported = json.loads(output.read_text(encoding="utf-8"))
    assert "schema_version" not in exported and exported["max_file_size"] == 2048
    vault, _, plain = exported["roles"]
    assert vault == {**VAULT, "secret_access_key": SECRET}
    assert plain["allowed_buckets"] is None
    assert run(*command, "--yes", code=1).err.rstrip() == "The output file already exists. Choose a new file."


def rollback_warning(origins):
    return (
        "Warning: ASM 1.8 allows storage on private addresses unless its environment forbids it. To keep them "
        f"refused, start it with ASM_ALLOWED_STORAGE_ORIGINS={origins}\n"
    )


@pytest.mark.parametrize("value", [None, "none", "http://10.0.0.5:9000"])
@pytest.mark.parametrize("mode", ["database", "managed"])
def test_rollback_says_how_1_8_stays_strict(run, tmp_path, monkeypatch, mode, value):
    if mode == "database":
        store(TEAM)
    else:
        write_rows(None, control=MANAGED)
        config.CONFIG_FILE.write_text(json.dumps(settings(TEAM)), encoding="utf-8")
    if value is not None:
        monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", value)
    result = run("config", "prepare-rollback", "--to", "1.8", "--output", tmp_path / "rollback.json", "--yes")
    assert result.err.startswith(rollback_warning(value or "none") + "Source generation: ")


def test_rollback_refuses_what_1_8_would_read_differently(run, tmp_path, monkeypatch):
    output = tmp_path / "rollback.json"
    command = ("config", "prepare-rollback", "--to", "1.8", "--output", output, "--yes")
    store({**DEFAULT, "allowed_buckets": []}, TEAM)
    assert run(*command, code=1).err.rstrip() == (
        "ASM 1.8 cannot represent No buckets. Remove these roles or explicitly change their bucket access before "
        "rollback.\nRoles: Default"
    )
    store_pinned(monkeypatch, sse_roles={})
    assert run(*command, code=1).err.rstrip() == (
        "Rollback requires every SSE-C role to have a valid approval. Approve or remove the listed roles.\nRoles: Vault"
    )
    store_pinned(monkeypatch, KEY_2)
    refused = run(*command, code=1)
    assert refused.err.startswith("These roles can't be used. Repair or remove them first.\nVault: ")
    assert not output.exists()
