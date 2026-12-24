"""Publishing the stored configuration: one transaction with the grants, or nothing (ASM-14)."""

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from threading import Barrier

import pytest
from sqlalchemy import delete, event
from sqlalchemy.exc import OperationalError
from tests.configuration.stored_config import DATABASE_MODE, DatabaseStore, rows, write_rows
from tests.configuration.test_configuration_protection import APPROVAL_TAG, KEY_1, KEY_2, PINNED

from another_s3_manager import access, config, configuration, control_record, database
from another_s3_manager.access import users
from another_s3_manager.configuration import document, service
from another_s3_manager.configuration.service import Change
from another_s3_manager.database import session_scope
from another_s3_manager.models import User

DEFAULT = {"name": "Default", "type": "default"}
TEAM = {"name": "Team", "type": "default"}
NEW = {"name": "New", "type": "default"}
KEYED = {"name": "Keyed", "type": "credentials", "access_key_id": "AKIA" + "A" * 16}
SECRET = "example-only-secret"
RULES = [
    {"claim": "groups", "value": "both", "roles": ["Default", "Team"]},
    {"claim": "groups", "value": "team", "roles": ["Team"]},
]


@pytest.fixture
def open_store(monkeypatch):
    monkeypatch.delenv("ASM_CONFIG_KEY_FILE", raising=False)
    monkeypatch.delenv("ASM_CONFIG_KEY", raising=False)

    def build(key=None, **settings):
        if key is not None:
            monkeypatch.setenv("ASM_CONFIG_KEY", key)
        return DatabaseStore(monkeypatch, {"roles": [DEFAULT, TEAM], **settings})

    return build


@pytest.fixture
def boss():
    return users.create_user("boss", "hash", is_admin=True, must_change_password=False)


@pytest.fixture
def member(boss):
    user = users.create_user("member", "hash", allowed_roles=["Default", "Team"], must_change_password=False)
    return users.update_user(user["username"], default_role="Team")


def save(store, actor, *, generation=None, **settings):
    expected = rows()[0][0] if generation is None else generation
    return store.authority.publish_web(settings, actor=actor, expected_generation=expected)


def grants():
    user = users.get_user_by_username("member")
    return user["allowed_roles"], user["default_role"]


def role_names():
    return [role["name"] for role in config.load_config(force_reload=True)["roles"]]


def refused(error, call, *args, **kwargs):
    with pytest.raises(error) as caught:
        call(*args, **kwargs)
    assert SECRET not in str(caught.value)
    return caught.value


# --- One transaction ---


def test_a_save_stores_the_document_and_prunes_the_grants_together(open_store, boss, member):
    store = open_store(auth={"oidc": {"role_mapping": {"rules": RULES}}})
    config.load_config()
    clears = len(store.clears)
    published = save(store, boss, roles=[DEFAULT, NEW])
    assert (published.generation, published.changed, published.removed_mapping_rules) == (2, True, (1,))
    by = f"user:{boss['id']}"
    control, stored, text = rows()
    assert control == stored == (2, by)
    assert [role["name"] for role in json.loads(text)["config"]["roles"]] == ["Default", "New"]
    assert grants() == (["Default"], None)
    loaded = config.load_config()
    assert loaded.authority == ("database", 2)
    assert loaded["auth"]["oidc"]["role_mapping"]["rules"] == [{**RULES[0], "roles": ["Default"]}]
    assert len(store.clears) == clears + 1


def test_a_role_created_again_inherits_no_old_grant(open_store, boss):
    store = open_store()
    users.create_user("member", "hash", allowed_roles=["Default", "New"], must_change_password=False)
    users.update_user("member", default_role="New")
    save(store, boss, roles=[DEFAULT, TEAM, NEW])
    assert grants() == (["Default"], None)


def database_error():
    return OperationalError("UPDATE example", {"document": SECRET}, Exception(SECRET))


@contextmanager
def failing_statement(start, position=1):
    """The database refuses the statement at this position among those that begin like this."""
    seen = []

    def fail(_connection, _cursor, statement, *_rest):
        if statement.startswith(start):
            seen.append(None)
            if len(seen) == position:
                raise database_error()

    engine = database.get_engine()
    event.listen(engine, "before_cursor_execute", fail)
    try:
        yield
    finally:
        event.remove(engine, "before_cursor_execute", fail)


@contextmanager
def failing_commit():
    def fail(_connection):
        raise database_error()

    engine = database.get_engine()
    event.listen(engine, "commit", fail)
    try:
        yield
    finally:
        event.remove(engine, "commit", fail)


@contextmanager
def failing_prune():
    original = access.prune_role_grants_in_transaction

    def fail(session, names):
        original(session, names)
        raise database_error()

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(access, "prune_role_grants_in_transaction", fail)
        yield


@pytest.mark.parametrize(
    "failure",
    [
        failing_prune,
        lambda: failing_statement("UPDATE app_config"),
        lambda: failing_statement("UPDATE app_config", 2),
        failing_commit,
    ],
    ids=["after-prune", "document-row", "control-row", "commit"],
)
def test_a_database_failure_at_any_step_changes_nothing(open_store, boss, member, caplog, failure):
    store = open_store()
    before = rows()
    with failure():
        error = refused(configuration.DocumentError, save, store, boss, generation=1, roles=[DEFAULT, NEW])
    assert error.code == "CONFIG_SAVE_FAILED"
    assert rows() == before
    assert grants() == (["Default", "Team"], "Team")
    assert role_names() == ["Default", "Team"]
    assert SECRET not in caplog.text
    assert save(store, boss, roles=[DEFAULT, NEW]).generation == 2


@pytest.mark.parametrize("driver_error", [True, False], ids=["driver-error", "other-error"])
def test_a_commit_whose_answer_is_lost_is_read_back(open_store, boss, member, monkeypatch, driver_error):
    """The database has the change, the publisher only sees an error."""
    store = open_store()
    dialect = database.get_engine().dialect
    commit = dialect.do_commit
    lost = dialect.loaded_dbapi.OperationalError(SECRET) if driver_error else ConnectionResetError("lost")

    def answer_lost(connection):
        commit(connection)
        raise lost

    with config.operation():
        config.load_config()
        with monkeypatch.context() as patch:
            patch.setattr(dialect, "do_commit", answer_lost)
            error = refused(configuration.DocumentError, save, store, boss, generation=1, roles=[DEFAULT])
            assert error.code == "CONFIG_SAVE_FAILED"
        # Still the same operation: what it does next sees the stored row.
        loaded = config.load_config()
        assert loaded.authority == ("database", 2) and loaded["roles"] == [DEFAULT]
    assert rows()[0][0] == rows()[1][0] == 2 and grants() == (["Default"], None)
    refused(configuration.ConfigConflict, save, store, boss, generation=1, roles=[DEFAULT, TEAM])


PROFILE = {"name": "Profile", "type": "profile", "profile_name": "p"}


@pytest.mark.parametrize(
    "role",
    [
        {"name": "New", "type": "profile"},
        {"name": "New", "type": "profile", "profile_name": ""},
        {"name": "New", "type": "unknown"},
        {**PROFILE, "profile_name": ""},
        {**PROFILE, "type": "assume_role", "role_arn": ""},
    ],
    ids=["no-profile", "new-empty-profile", "unknown-type", "emptied-profile", "empty-arn"],
)
def test_a_new_or_changed_role_must_be_usable(open_store, boss, member, role):
    store = open_store(roles=[DEFAULT, TEAM, PROFILE])
    before = rows()
    kept = [DEFAULT] if role["name"] == "Profile" else [DEFAULT, PROFILE]
    refused(configuration.ConfigUpdateError, save, store, boss, roles=[*kept, role])
    assert rows() == before and grants() == (["Default", "Team"], "Team")


def publish_settings(store, config_document):
    """An operator command: it hands over a document and nothing else."""
    return store.authority.publish(
        lambda stored, _ring: Change(document.StoredDocument(config_document, stored.protection)),
        expected_generation=rows()[0][0],
        updated_by="console",
        check_writer=lambda _session: None,
    )


def test_every_publisher_prunes_removed_and_recreated_names(open_store, member):
    auth = {"oidc": {"role_mapping": {"rules": RULES}}}
    store = open_store(auth=auth)
    published = publish_settings(store, {"roles": [DEFAULT], "auth": auth})
    assert published.removed_mapping_rules == (1,)
    assert grants() == (["Default"], None)
    assert config.load_config()["auth"]["oidc"]["role_mapping"]["rules"] == [{**RULES[0], "roles": ["Default"]}]
    # Granted behind the publisher's back: the recreated role still starts without grants.
    users.update_user("member", allowed_roles=["Default", "Team"], default_role="Team")
    publish_settings(store, {"roles": [DEFAULT, TEAM]})
    assert grants() == (["Default"], None)


def test_a_document_this_version_could_not_open_is_never_stored(open_store, boss, monkeypatch):
    store = open_store()

    def prepare(stored, _ring):
        broken = {**stored.config, "mcp_oauth": {"enabled": "maybe"}}
        return Change(document.StoredDocument(broken, stored.protection))

    with pytest.raises(configuration.ConfigUnavailable):
        store.authority.publish(prepare, expected_generation=1, updated_by="console", check_writer=lambda session: None)
    assert rows()[0][0] == 1


# --- Who may publish, and over what ---


def test_another_generation_is_a_conflict(open_store, boss, member):
    store = open_store()
    store.change(max_file_size=2048)
    before = rows()
    error = refused(configuration.ConfigConflict, save, store, boss, generation=1, roles=[DEFAULT])
    assert error.code == "CONFIG_CONFLICT" and error.current_generation == 2
    assert rows() == before and grants() == (["Default", "Team"], "Team")


@pytest.mark.parametrize("own_process_lock", [True, False], ids=["one-process", "two-processes"])
def test_one_of_two_concurrent_publishers_wins(open_store, boss, member, monkeypatch, own_process_lock):
    store = open_store()
    if not own_process_lock:
        # Another process shares the database only.
        monkeypatch.setattr(access, "role_grants_lock", nullcontext())
        monkeypatch.setattr(config, "_config_lock", nullcontext())
    start = Barrier(2)

    def publish(size):
        start.wait(10)
        try:
            return save(store, boss, generation=1, roles=[DEFAULT], max_file_size=size)
        except configuration.ConfigConflict as error:
            return error.current_generation

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = {size: pool.submit(publish, size) for size in (1024, 2048)}
        results = {size: future.result(30) for size, future in results.items()}
    winner = [size for size, result in results.items() if isinstance(result, configuration.Publication)]
    assert len(winner) == 1 and 2 in results.values()
    assert rows()[0][0] == rows()[1][0] == 2
    assert config.load_config()["max_file_size"] == winner[0]
    assert grants() == (["Default"], None)


@pytest.mark.parametrize(
    "change",
    [
        {"is_disabled": True},
        {"is_admin": False},
        {"session_epoch": 99},
        {"auth_generation": "replaced"},
        {"must_change_password": True},
        None,
    ],
    ids=["disabled", "demoted", "signed-out", "replaced", "owes-password", "deleted"],
)
def test_a_stale_web_actor_publishes_nothing(open_store, boss, member, change):
    store = open_store()
    with session_scope() as session:
        if change is None:
            session.execute(delete(User).where(User.id == boss["id"]))
        else:
            row = session.get(User, boss["id"])
            for name, value in change.items():
                setattr(row, name, value)
    before = rows()
    refused(access.AccessDenied, save, store, boss, roles=[DEFAULT])
    assert rows() == before and grants() == (["Default", "Team"], "Team")


def test_the_same_document_keeps_the_generation(open_store, boss):
    store = open_store()
    settings = {"roles": [DEFAULT, TEAM], "max_file_size": 2048}
    assert save(store, boss, **settings).generation == 2  # stores the effective defaults
    clears, before = len(store.clears), rows()
    again = save(store, boss, **settings)
    assert (again.generation, again.changed) == (2, False)
    assert rows() == before and len(store.clears) == clears


def test_an_exhausted_generation_is_refused(open_store, boss):
    store = open_store()
    write_rows(document.StoredDocument(store.settings), generation=2**63 - 1)
    before = rows()
    error = refused(configuration.DocumentError, save, store, boss, roles=[DEFAULT])
    assert error.code == "CONFIG_SAVE_FAILED" and rows() == before


@pytest.mark.parametrize(
    "extra,code",
    [
        ({"mcp_oauth": {"enabled": True}}, "CONFIG_OPERATOR_ONLY"),
        ({"auth": {"oidc": {"email_linking": True}}}, "CONFIG_OPERATOR_ONLY"),
        ({"auth": {"local_login": "off"}}, "CONFIG_OPERATOR_ONLY"),
        ({"auth": {"oidc": {"role_mapping": {"rules": []}}}}, "CONFIG_OPERATOR_ONLY"),
        ({"protection": {}}, "CONFIG_RUNTIME_FIELD"),
        ({"control": {}}, "CONFIG_RUNTIME_FIELD"),
        ({"roles": [{**KEYED, "secret_access_key": {"encrypted": {}}}]}, "CONFIG_RUNTIME_FIELD"),
    ],
)
def test_what_a_web_admin_may_not_send(open_store, boss, extra, code):
    store = open_store()
    error = refused(configuration.DocumentError, save, store, boss, **{"roles": [DEFAULT, TEAM], **extra})
    assert error.code == code and rows()[0][0] == 1


# --- Secrets and approvals ---


def stored_role(name):
    return next(role for role in json.loads(rows()[2])["config"]["roles"] if role["name"] == name)


def loaded_role(name):
    return next(role for role in config.load_config()["roles"] if role["name"] == name)


def test_a_secret_is_stored_encrypted_and_kept_on_blank(open_store, boss, caplog):
    caplog.set_level(logging.DEBUG)
    store = open_store(key=KEY_1)
    save(store, boss, roles=[DEFAULT, {**KEYED, "secret_access_key": SECRET}])
    assert SECRET not in rows()[2]
    assert loaded_role("Keyed")["secret_access_key"] == SECRET
    envelope = stored_role("Keyed")["secret_access_key"]
    save(store, boss, roles=[DEFAULT, {**KEYED, "secret_access_key": ""}], max_file_size=2048)
    assert stored_role("Keyed")["secret_access_key"] == envelope
    assert loaded_role("Keyed")["secret_access_key"] == SECRET
    assert SECRET not in caplog.text


def test_the_first_secret_creates_the_default_key(open_store, boss, tmp_path):
    store = open_store()
    save(store, boss, roles=[DEFAULT])
    assert not (tmp_path / "data" / "config.key").exists()
    save(store, boss, roles=[DEFAULT, {**KEYED, "secret_access_key": SECRET}])
    assert (tmp_path / "data" / "config.key").exists()
    assert loaded_role("Keyed")["secret_access_key"] == SECRET


def test_a_role_stored_without_its_secret_never_blocks_an_unrelated_save(open_store, boss):
    """5.2: 1.8.0 refuses this save."""
    store = open_store(roles=[DEFAULT, KEYED])
    assert loaded_role("Keyed")["type"] == "unavailable"
    save(store, boss, roles=[DEFAULT, KEYED], max_file_size=2048)
    assert stored_role("Keyed") == KEYED and config.load_config()["max_file_size"] == 2048
    # A change to that role is validated like any other.
    renamed = {**KEYED, "access_key_id": "AKIA" + "B" * 16}
    refused(configuration.ConfigUpdateError, save, store, boss, roles=[DEFAULT, renamed])


def test_a_key_outage_costs_no_secret_and_takes_no_new_one(open_store, boss, member, monkeypatch):
    store = open_store(key=KEY_1)
    save(store, boss, roles=[DEFAULT, TEAM, {**KEYED, "secret_access_key": SECRET}])
    envelope = stored_role("Keyed")["secret_access_key"]
    monkeypatch.setenv("ASM_CONFIG_KEY", KEY_2)
    store.restart()
    loaded = config.load_config()
    assert loaded.unavailable_roles["Keyed"][0] == "ROLE_CREDENTIAL_UNAVAILABLE"
    assert loaded_role("Keyed") == {"name": "Keyed", "type": "unavailable", "allowed_buckets": None}

    save(store, boss, roles=[DEFAULT, TEAM, KEYED], max_file_size=2048)
    assert stored_role("Keyed")["secret_access_key"] == envelope
    before = rows()
    other = {**KEYED, "name": "Other", "secret_access_key": SECRET}
    error = refused(configuration.DocumentError, save, store, boss, roles=[DEFAULT, KEYED, other])
    assert error.code == "CONFIG_KEY_UNAVAILABLE"
    assert rows() == before and grants() == (["Default", "Team"], "Team")

    monkeypatch.setenv("ASM_CONFIG_KEY", KEY_1)
    store.restart()
    assert loaded_role("Keyed")["secret_access_key"] == SECRET


@pytest.mark.parametrize("key", [KEY_1, KEY_2], ids=["key", "key-outage"])
def test_an_approved_sse_role_keeps_its_connection_and_approval(open_store, boss, key):
    store = open_store(key=key)
    write_rows(json.dumps(PINNED), generation=2)
    blank = [
        {name: value for name, value in role.items() if name != "sse_kms_key_id"} for role in PINNED["config"]["roles"]
    ]
    blank[0]["secret_access_key"] = ""

    moved = [{**blank[0], "endpoint_url": "https://other.example.com"}, *blank[1:]]
    error = refused(configuration.DocumentError, save, store, boss, roles=moved)
    assert error.code == "CONFIG_OPERATOR_ONLY" and rows()[0][0] == 2

    save(store, boss, roles=[{**blank[0], "description": "renamed"}, *blank[1:]])
    stored = json.loads(rows()[2])
    assert stored["protection"]["sse_roles"] == {"Vault": APPROVAL_TAG}
    assert stored["config"]["roles"][0] == {**PINNED["config"]["roles"][0], "description": "renamed"}
    assert stored["config"]["roles"][1] == PINNED["config"]["roles"][1]


def test_an_sse_role_created_on_the_web_waits_for_the_operator(open_store, boss):
    store = open_store(key=KEY_1)
    vault = {**PINNED["config"]["roles"][0], "secret_access_key": SECRET}
    save(store, boss, roles=[DEFAULT, vault])
    loaded = config.load_config()
    assert loaded.unavailable_roles["Vault"][0] == "ROLE_OPERATOR_APPROVAL_REQUIRED"
    assert loaded_role("Vault")["type"] == "unavailable"
    assert json.loads(rows()[2])["protection"]["sse_roles"] == {}


# --- Activation and unusable rows ---


def test_a_stored_generation_that_did_not_activate_is_loaded_on_the_next_use(open_store, boss, monkeypatch):
    store = open_store()
    config.load_config()

    def broken():
        raise RuntimeError(SECRET)

    with monkeypatch.context() as patch:
        patch.setattr(store.authority, "_clear_clients", broken)
        assert save(store, boss, roles=[DEFAULT]).generation == 2
        # Neither the old roles nor the new ones are served over clients that were not cleared.
        refused(configuration.ConfigUnavailable, config.load_config)
    assert role_names() == ["Default"]


def test_a_failed_activation_read_leaves_no_snapshot(open_store, boss, monkeypatch):
    store = open_store()
    config.load_config()
    assert store.authority._current.generation == 1

    def unreadable(_session):
        raise database_error()

    with monkeypatch.context() as patch:
        # While publishing, only the activation reads the generation alone.
        patch.setattr(service, "_read_generation", unreadable)
        assert save(store, boss, generation=1, roles=[DEFAULT]).generation == 2
    assert store.authority._current is None
    assert role_names() == ["Default"]


def unusable_rows():
    stored = document.StoredDocument({"roles": [DEFAULT]})
    marked = control_record.ControlRecord("database", control_record.FRESH, downgrade_target="c180a001").dump()
    return {
        "no-document": lambda: write_rows(None, generation=2),
        "broken-document": lambda: write_rows('{"broken": "' + SECRET, generation=2),
        "different-generations": lambda: write_rows(stored, generation=2, document_generation=3),
        "not-active": lambda: write_rows(stored, generation=2, control=control_record.new(control_record.FRESH).dump()),
        "downgrading": lambda: write_rows(stored, generation=2, control=marked),
        "broken-control": lambda: write_rows(stored, generation=2, control=DATABASE_MODE[:-1]),
        "invalid-settings": lambda: write_rows(
            document.StoredDocument({"roles": [DEFAULT], "mcp_oauth": {"enabled": "maybe"}}), generation=2
        ),
    }


@pytest.mark.parametrize("case", list(unusable_rows()))
def test_unusable_rows_are_refused_without_a_fallback(open_store, boss, caplog, case):
    store = open_store()
    assert role_names() == ["Default", "Team"]
    unusable_rows()[case]()
    error = refused(configuration.ConfigUnavailable, config.load_config)
    assert error.public_detail()["code"] == "CONFIG_UNAVAILABLE"
    assert SECRET not in caplog.text
    refused((configuration.ConfigUnavailable, configuration.DocumentError), save, store, boss, generation=2, roles=[])
    write_rows(document.StoredDocument({"roles": [TEAM]}), generation=4)
    assert role_names() == ["Team"]


def test_a_database_that_can_not_be_read_is_unavailable(open_store, caplog):
    open_store()
    config.load_config()

    def fail(_connection, _cursor, statement, *_rest):
        if "FROM app_config" in statement:
            raise database_error()

    engine = database.get_engine()
    event.listen(engine, "before_cursor_execute", fail)
    try:
        refused(configuration.ConfigUnavailable, config.load_config)
    finally:
        event.remove(engine, "before_cursor_execute", fail)
    assert SECRET not in caplog.text
    assert role_names() == ["Default", "Team"]
