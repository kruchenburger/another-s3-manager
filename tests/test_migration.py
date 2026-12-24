"""Tests for one-shot JSON → SQLite migration."""

import json
import logging
import time

import pytest

from tests.settings_store import save_config


def test_migration_imports_users_and_bans(db_session, tmp_path, monkeypatch):
    """JSON files exist + DB empty → users and bans imported, JSON renamed to .migrated.bak."""
    from another_s3_manager.constants import get_bans_file, get_users_file

    users_file = get_users_file()
    bans_file = get_bans_file()
    users_file.write_text(
        json.dumps(
            {
                "users": [
                    {
                        "username": "alice",
                        "password_hash": "h1",
                        "is_admin": False,
                        "allowed_roles": ["r1"],
                        "theme": "dark",
                    },
                    {"username": "bob", "password_hash": "h2", "is_admin": True, "allowed_roles": [], "theme": "auto"},
                ]
            }
        )
    )
    now = time.time()
    bans_file.write_text(
        json.dumps(
            {
                "alice": {"banned_until": now + 3600, "banned_at": now, "reason": "test"},
            }
        )
    )

    # Wipe any default admin so we know if migration ran
    from another_s3_manager.users import save_users

    save_users({"users": []})

    from another_s3_manager.migration import migrate_json_if_needed

    migrate_json_if_needed()

    from another_s3_manager.users import load_bans, load_users

    users = {u["username"] for u in load_users()["users"]}
    assert users == {"alice", "bob"}

    bans = load_bans()
    assert "alice" in bans

    # JSON files renamed
    assert not users_file.exists()
    assert (users_file.parent / "users.json.migrated.bak").exists()


def test_migration_skips_when_db_already_has_users(db_session, tmp_path):
    """If users already exist in the DB, migration is a no-op."""
    from another_s3_manager.constants import get_users_file
    from another_s3_manager.users import create_user

    create_user(username="existing", password_hash="h")
    users_file = get_users_file()
    users_file.write_text(json.dumps({"users": [{"username": "fromjson", "password_hash": "h"}]}))

    from another_s3_manager.migration import migrate_json_if_needed

    migrate_json_if_needed()

    from another_s3_manager.users import get_user_by_username

    assert get_user_by_username("fromjson") is None
    # JSON file untouched
    assert users_file.exists()


def test_migration_no_json_files_no_op(db_session, tmp_path):
    """No JSON files at all → migration does nothing, no error."""
    from another_s3_manager.migration import migrate_json_if_needed

    migrate_json_if_needed()  # should not raise


def test_the_line_without_json_files_is_about_the_1_x_accounts(db_session, caplog):
    from another_s3_manager.migration import migrate_json_if_needed

    with caplog.at_level(logging.INFO):
        migrate_json_if_needed()
    assert "No users.json or bans.json from 1.x to import." in caplog.messages


def test_migration_corrupt_users_json_raises(db_session, tmp_path):
    """Corrupt users.json → exception (caller decides what to do, e.g. exit at startup)."""
    from another_s3_manager.constants import get_users_file
    from another_s3_manager.users import save_users

    save_users({"users": []})
    get_users_file().write_text("{ not valid json")

    from another_s3_manager.migration import migrate_json_if_needed

    with pytest.raises(json.JSONDecodeError):
        migrate_json_if_needed()


# --- all or nothing: both files in one transaction ---


@pytest.fixture
def legacy(db_session):
    """Two accounts and one ban in JSON files next to an empty database."""
    from another_s3_manager.constants import get_bans_file, get_users_file

    now = time.time()
    get_users_file().write_text(
        json.dumps(
            {
                "users": [
                    {"username": "admin", "password_hash": "HASH1", "is_admin": True},
                    {"username": "eve", "password_hash": "HASH2", "allowed_roles": ["b", "a", "b"], "theme": None},
                ]
            }
        )
    )
    get_bans_file().write_text(
        json.dumps({"eve": {"banned_until": now + 3600, "banned_at": now, "reason": "x"}, "gone": {"banned_until": 1}})
    )
    return get_users_file(), get_bans_file()


def stored():
    from another_s3_manager.users import get_all_users, load_bans

    return {user["username"] for user in get_all_users()}, set(load_bans())


def test_interruption_between_users_and_bans_imports_nothing(legacy):
    """The ban must never be lost: a half-done import used to keep the user and skip the ban."""
    from sqlalchemy import event

    from another_s3_manager import database
    from another_s3_manager.migration import migrate_json_if_needed

    engine = database.get_engine()

    def fail(conn, cursor, statement, params, context, many):
        if statement.startswith("INSERT INTO bans"):
            raise RuntimeError("killed")

    event.listen(engine, "before_cursor_execute", fail)
    try:
        with pytest.raises(RuntimeError):
            migrate_json_if_needed()
    finally:
        event.remove(engine, "before_cursor_execute", fail)
    assert stored() == (set(), set())
    assert all(path.exists() for path in legacy)
    migrate_json_if_needed()
    assert stored() == ({"admin", "eve"}, {"eve"})
    assert not any(path.exists() for path in legacy)


def test_failed_rename_never_replays_the_files(legacy, monkeypatch):
    """Interrupted after the commit: a ban lifted since then stays lifted."""
    from another_s3_manager import access, migration

    def fail(path):
        raise PermissionError("read-only")

    with monkeypatch.context() as patch:
        patch.setattr(migration, "_backup_file", fail)
        migration.migrate_json_if_needed()
    assert stored() == ({"admin", "eve"}, {"eve"})
    assert access.unban_user("eve")
    migration.migrate_json_if_needed()
    assert stored() == ({"admin", "eve"}, set())
    assert all(path.exists() for path in legacy)


def test_import_keeps_grants_and_the_legacy_default_role(legacy):
    from another_s3_manager import config, users
    from another_s3_manager.migration import migrate_json_if_needed

    cfg = config.load_config(force_reload=True)
    save_config({**cfg, "default_role": "b"})
    migrate_json_if_needed()
    eve = users.get_user_by_username("eve")
    assert (eve["allowed_roles"], eve["default_role"], eve["theme"]) == (["a", "b"], "b", "auto")
    assert eve["password_set_via"] == "ui" and eve["is_admin"] is False
    assert users.get_user_by_username("admin")["default_role"] is None


@pytest.mark.parametrize("content", [{}, {"users": []}], ids=str)
def test_empty_users_json_means_no_accounts(db_session, content):
    """1.8 imported nothing from these files and retired them; there is no account in them to lose."""
    from another_s3_manager import migration, users
    from another_s3_manager.constants import get_users_file

    path = get_users_file()
    path.write_text(json.dumps(content))
    assert migration.read_legacy_accounts() == migration.LegacyAccounts()
    migration.migrate_json_if_needed()
    assert stored() == (set(), set())
    assert not path.exists() and path.with_name("users.json.migrated.bak").exists()
    # The file no longer holds back the default admin.
    users.load_users()
    assert users.get_user_by_username("admin")["is_admin"]


def test_empty_bans_json_means_no_bans(legacy):
    from another_s3_manager import migration
    from another_s3_manager.constants import get_bans_file

    get_bans_file().write_text("{}")
    migration.migrate_json_if_needed()
    names, bans = stored()
    assert len(names) == 2 and not bans


@pytest.mark.parametrize("name", ["users.json", "bans.json"])
def test_zero_byte_file_is_refused_like_in_1_8(legacy, name):
    """A truncated file may have held accounts: 1.8 refused to start as well."""
    from another_s3_manager import migration

    (legacy[0].parent / name).write_text("")
    with pytest.raises(json.JSONDecodeError):
        migration.migrate_json_if_needed()
    assert stored() == (set(), set())


@pytest.mark.parametrize(
    "name,content",
    [
        ("users.json", None),
        ("users.json", []),
        ("users.json", {"users": None}),
        ("users.json", {"users": {}}),
        ("users.json", {"users": ""}),
        ("users.json", [{"username": "a", "password_hash": "SECRET"}]),
        ("users.json", {"user": [{"username": "a", "password_hash": "SECRET"}]}),
        ("users.json", {"users": {"a": "SECRET"}}),
        ("users.json", {"users": ["SECRET"]}),
        ("users.json", {"users": [{"username": "a"}]}),
        ("users.json", {"users": [{"username": "", "password_hash": "SECRET"}]}),
        ("users.json", {"users": [{"username": "a", "password_hash": "SECRET", "is_admin": "yes"}]}),
        ("users.json", {"users": [{"username": "a", "password_hash": "SECRET", "allowed_roles": [1]}]}),
        ("users.json", {"users": [{"username": "a", "password_hash": "SECRET"}] * 2}),
        ("bans.json", None),
        ("bans.json", []),
        ("bans.json", ["SECRET"]),
        ("bans.json", {"eve": "SECRET"}),
        ("bans.json", {"eve": {"banned_until": "SECRET"}}),
        ("bans.json", {"eve": {"banned_until": True}}),
        ("bans.json", {"eve": {"banned_until": float("nan")}}),
        ("bans.json", {"eve": {"banned_until": 5, "reason": ["SECRET"]}}),
    ],
)
def test_one_invalid_file_imports_nothing(legacy, name, content):
    from another_s3_manager import access, migration, users

    (legacy[0].parent / name).write_text(json.dumps(content))
    with pytest.raises(migration.LegacyAccountsInvalid) as error:
        migration.migrate_json_if_needed()
    assert name in str(error.value) and "SECRET" not in str(error.value)
    with pytest.raises(access.AccessDenied, match="not imported yet"):
        users.load_users()
    assert stored() == (set(), set())
    assert all(path.exists() for path in legacy)
    assert json.dumps(content) == (legacy[0].parent / name).read_text()


def test_no_default_admin_while_the_import_is_pending(legacy):
    """Creating one would fill the table and block the import for good."""
    from another_s3_manager import access, migration, users

    for create in (users.load_users, lambda: access.reset_admin_password("hash")):
        with pytest.raises(access.AccessDenied, match="not imported yet"):
            create()
    assert stored() == (set(), set())
    migration.migrate_json_if_needed()
    assert access.reset_admin_password("hash") == "updated"


def test_bans_without_users_do_not_block_the_default_admin(legacy):
    from another_s3_manager import migration, users

    legacy[0].unlink()
    migration.migrate_json_if_needed()
    assert not legacy[1].exists()
    assert [user["username"] for user in users.load_users()["users"]] == ["admin"]
