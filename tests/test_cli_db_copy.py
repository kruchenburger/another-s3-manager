"""SQLite snapshot and CLI checks, plus transfers to isolated server databases."""

import json
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime

import pytest
from sqlalchemy import Engine, event, select, text
from sqlalchemy import inspect as sqlalchemy_inspect
from sqlalchemy.orm import Session

from another_s3_manager import access, api_tokens, cli, config, control_record, database, database_copy, schema, users
from another_s3_manager.models import ApiToken, AppConfig, Ban, Base, User, UserIdentity, UserRole
from tests.configuration.test_configuration_protection import KEY_1, KEY_2, PINNED
from tests.settings_store import save_config

MANAGED = control_record.ControlRecord("managed", control_record.LEGACY_SQLITE_FILES)
CONFIGURED = control_record.ControlRecord("database", control_record.FRESH)
TARGET = "postgresql://db/asm"


@pytest.fixture
def source(tmp_path, monkeypatch):
    path = tmp_path / "source # %.db"
    with monkeypatch.context() as patch:
        patch.setenv("DATABASE_URL", f"sqlite:///{path}")
        schema.ensure_schema(explicit=True)
    set_source_control(path, MANAGED)
    return path


def run(capsys, *args, code=0):
    capsys.readouterr()
    assert cli.main(["db", "copy", *args]) == code
    out, err = capsys.readouterr()
    if code:
        assert not out
        return err.rstrip()
    assert not err
    return out.rstrip()


@pytest.mark.sqlite_only
def test_usage(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit) as exc:
        cli.main(["db", "copy"])
    assert exc.value.code == 2
    assert "--yes" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        cli.main(["db", "copy", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert all(flag in help_text for flag in ("--from", "--to", "--replace", "--yes"))
    with pytest.raises(SystemExit) as exc:
        cli.main(["db", "copy", "--yes", "mysql://user:MARK_SECRET@db/asm"])
    assert exc.value.code == 2
    assert "MARK_SECRET" not in capsys.readouterr().err


@pytest.mark.sqlite_only
def test_refusals(tmp_path, monkeypatch, capsys):
    directory = tmp_path / "uninitialised"
    monkeypatch.setenv("DATA_DIR", str(directory))
    assert run(capsys, "--yes", code=1) == "No target database: set DATABASE_URL or pass --to."
    assert run(capsys, "--yes", "--to", "sqlite:///target.db", code=1) == (
        "The target must be a PostgreSQL or MySQL database."
    )
    monkeypatch.setenv("DATABASE_URL_FILE", str(tmp_path / "missing"))
    assert "cannot be read" in run(capsys, "--yes", code=1)
    args = ("--yes", "--to", TARGET)
    assert run(capsys, *args, code=1) == f"No SQLite database at {directory / 'another_s3_manager.db'}."
    assert not directory.exists()
    path = tmp_path / "invalid.db"
    path.write_bytes(b"not a database" * 10)
    for invalid in (str(path), str(tmp_path), "postgresql://private:secret@db/source"):
        assert run(capsys, *args, "--from", invalid, code=1) == "The source must be a SQLite database file."


@pytest.mark.sqlite_only
def test_schema_error_never_echoes_driver_text(source, mocker, capsys, caplog):
    mocker.patch.object(schema, "database_status", return_value=schema.DatabaseStatus("unused", None))
    connection = mocker.patch.object(database, "migration_connection").return_value
    connection.dialect.name = "postgresql"
    mocker.patch.object(schema, "_ensure_server", side_effect=OSError("MARK_PRIVATE"))
    error = run(capsys, "--from", str(source), "--to", TARGET, "--yes", code=1)
    assert error == "Database schema operation failed (OSError)."
    assert "MARK_PRIVATE" not in error + caplog.text


@pytest.mark.sqlite_only
def test_wrong_revision(source, capsys):
    args = ("--yes", "--to", TARGET, "--from", str(source))
    with closing(sqlite3.connect(source)) as db:
        db.execute("UPDATE alembic_version SET version_num='35173f08b83b'")
        db.commit()
    assert run(capsys, *args, code=1) == (
        "The source database is at revision 35173f08b83b; this ASM version needs c200a001. "
        "Start this ASM version once on the SQLite database, then run the copy again."
    )


@pytest.mark.sqlite_only
def test_missing_wal_index(source, capsys):
    args = ("--yes", "--to", TARGET, "--from", str(source))
    source.with_name(source.name + "-wal").touch()
    assert run(capsys, *args, code=1) == (
        f"Cannot open {source} read-only (missing WAL index). Stop ASM and check file permissions."
    )


@pytest.mark.sqlite_only
def test_preflight(source, capsys, monkeypatch, caplog):
    with closing(sqlite3.connect(source)) as db:
        db.execute("PRAGMA foreign_keys=OFF")
        db.execute(
            "INSERT INTO users (id, username, password_hash, is_admin, theme, session_epoch, created_at, updated_at) "
            "VALUES (1, ?, ?, 2, 'auto', 2147483648, 'MARK_DATE', '2024-01-01 00:00:00')",
            ("MARK_NAME" * 40, "MARK_HASH\0"),
        )
        db.execute("INSERT INTO user_roles VALUES (2, 99, 'MARK_GRANT')")
        db.execute("INSERT INTO oidc_login_transactions VALUES (?, 'MARK_DATE', NULL)", ("abcdef01" + "b" * 56,))
        db.commit()
    monkeypatch.setattr(database, "server_reader", lambda *_: pytest.fail("contacted server before preflight"))
    error = run(capsys, "--from", str(source), "--yes", "--to", TARGET, code=1)
    assert error.startswith("Cannot copy:\n")
    for col in ("username", "password_hash", "is_admin", "session_epoch", "created_at"):
        assert f"users.{col} of row 1:" in error
    assert "user_roles.user_id of row 2:" in error
    assert "oidc_login_transactions.expires_at of row abcdef01:" in error
    assert "MARK_" not in error + caplog.text
    assert "abcdef01b" not in error + caplog.text


@pytest.mark.sqlite_only
def test_error_limit(source, capsys):
    with closing(sqlite3.connect(source)) as db:
        db.executemany(
            "INSERT INTO oidc_login_transactions VALUES (?, 'bad', NULL)", [(f"{i:064x}",) for i in range(23)]
        )
        db.commit()
    lines = run(capsys, "--yes", "--to", TARGET, "--from", str(source), code=1).splitlines()
    assert len(lines) == 22
    assert lines[-1] == "… and 3 more"


@pytest.mark.sqlite_only
@pytest.mark.parametrize("mode", ["wal", "delete"])
def test_prompt_and_read_only_snapshot(source, capsys, monkeypatch, mode):
    with closing(sqlite3.connect(source)) as db:
        assert db.execute(f"PRAGMA journal_mode={mode}").fetchone() == (mode,)
    before = source.read_bytes()
    statements = []
    connect = sqlite3.connect

    def trace(filename, **kwargs):
        # A cleanly closed WAL file is read alone, so no -wal/-shm is created.
        assert filename == source.as_uri() + "?mode=ro" + ("&immutable=1" if mode == "wal" else "")
        assert kwargs["uri"]
        db = connect(filename, **kwargs)
        db.set_trace_callback(statements.append)
        return db

    def status(*, url):
        assert url.host == "db"
        return schema.DatabaseStatus("unused", None)

    prompts = []
    monkeypatch.setattr(sqlite3, "connect", trace)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda question: prompts.append(question) or "")
    monkeypatch.setattr(schema, "database_status", status)
    monkeypatch.setattr(schema, "ensure_schema", lambda **kw: pytest.fail("wrote before confirmation"))
    url = "postgresql://hidden:MARK_PASSWORD@db/asm?application_name=MARK_APP"
    assert run(capsys, "--from", str(source), "--to", url, code=1) == "Copy cancelled."
    assert prompts == [
        f"Copy 0 users, 0 role grants, 0 tokens, 0 bans, 0 SSO identities from {source}\n"
        "into postgresql at db:5432/asm? [y/N] "
    ]
    assert statements[0] == "BEGIN" and statements.count("BEGIN") == 1
    # Only the read-only change marker; no PRAGMA that could switch the journal or write.
    pragmas = [sql for sql in statements if "PRAGMA" in sql.upper()]
    assert pragmas == ([] if mode == "wal" else ["PRAGMA data_version"])
    assert source.read_bytes() == before


def seed(source, size, *, children=True, prefix="member"):
    with closing(sqlite3.connect(source)) as db:
        db.executemany(
            "INSERT INTO users (id, username, password_hash, is_admin, theme, created_at, updated_at) "
            "VALUES (?, ?, 'MARK_PASSWORD', 0, 'auto', '2020-01-01 01:02:03.123456', '2020-01-02 00:00:00')",
            [(i, f"{prefix}{i}") for i in range(1, size + 1)],
        )
        if children:
            db.execute("INSERT INTO user_roles (id, user_id, role_name) SELECT id, id, 'grant' FROM users")
            db.execute(
                "INSERT INTO bans (id, user_id, banned_until, banned_at, reason, created_at) "
                "SELECT id, id, 1712345678.125, 1712345600.5, 'reason', created_at FROM users"
            )
            db.execute(
                "INSERT INTO api_tokens (id, user_id, token_hash, name, created_at, is_read_only, max_read_bytes) "
                "SELECT id, id, 'MARK_TOKEN' || id, 'token', created_at, 1, 123 FROM users"
            )
            db.execute(
                "INSERT INTO user_identities (id, user_id, issuer, subject, created_at) "
                "SELECT id, id, 'issuer', 'MARK_SUBJECT' || id, created_at FROM users"
            )
        db.commit()


@pytest.mark.sqlite_only
def test_verify_rejects_missing_extra_and_changed_rows(source):
    seed(source, 2)
    with closing(sqlite3.connect(source)) as db:
        db.execute("INSERT INTO oidc_login_transactions VALUES (?, '2026-01-01 01:00:00+01:00', NULL)", ("f" * 64,))
        db.commit()
    cutoff = datetime(2026, 1, 1, tzinfo=UTC)
    # Exercise the comparison separately from server setup using a second local fixture.
    engine = database.get_engine()
    with database.sqlite_reader(source) as cursor, Session(engine) as session:
        assert database_copy._preflight(cursor, cutoff)["oidc_login_transactions"] == 0
        with pytest.raises(database_copy.CopyError, match=r"users \(row 1, column id\)"):
            database_copy._verify(session, cursor, cutoff)
        session.rollback()
        seed(engine.url.database, 2)
        database_copy._verify(session, cursor, cutoff)
        session.execute(text("UPDATE api_tokens SET name='other' WHERE id=2"))
        with pytest.raises(database_copy.CopyError, match=r"api_tokens \(row 2, column name\)"):
            database_copy._verify(session, cursor, cutoff)
        session.rollback()
        session.execute(text("INSERT INTO user_roles VALUES (3, 1, 'other')"))
        with pytest.raises(database_copy.CopyError, match=r"user_roles \(row 3, column id\)"):
            database_copy._verify(session, cursor, cutoff)


@pytest.mark.parametrize("mode", ["wal", "delete"])
def test_journal_snapshot(disposable_database, source, capsys, monkeypatch, mode):
    with closing(sqlite3.connect(source)) as writer:
        assert writer.execute(f"PRAGMA journal_mode={mode}").fetchone() == (mode,)
        original = source.read_bytes()
        seed(source, 1)
        before = source.read_bytes()
        if mode == "wal":
            assert before == original

        def confirm(question):
            # A running ASM: WAL lets it commit after the snapshot; DELETE blocks it until the copy ends.
            writer.execute("UPDATE users SET username='later' WHERE id=1")
            writer.commit()
            return "y"

        def blocked(question):
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                confirm(question)
            writer.rollback()
            return "y"

        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        monkeypatch.setattr("builtins.input", confirm if mode == "wal" else blocked)
        writer.execute("PRAGMA busy_timeout=0")
        if mode == "wal":
            assert run(capsys, "--from", str(source), code=1) == (
                f"{database_copy._SOURCE_CHANGED}\nThe newly created target schema remains empty."
            )
        else:
            run(capsys, "--from", str(source))
            assert source.read_bytes() == before
        assert writer.execute("PRAGMA journal_mode").fetchone() == (mode,)
    with disposable_database.connect() as conn:
        assert conn.scalars(select(User.username)).all() == ([] if mode == "wal" else ["member1"])


def directory_state(directory):
    return {
        p.name: (p.stat().st_size, p.stat().st_mtime_ns, p.read_bytes()) if p.is_file() else None
        for p in directory.iterdir()
    }


def cold_wal(source):
    with closing(sqlite3.connect(source)) as db:
        assert db.execute("PRAGMA journal_mode=wal").fetchone() == ("wal",)
    assert not source.with_name(source.name + "-wal").exists()
    assert source.read_bytes()[18:20] == b"\x02\x02"


@pytest.mark.sqlite_only
@pytest.mark.parametrize("mode", ["hot-wal", "cold-wal", "delete"])
def test_snapshot_detects_later_commits(source, mode):
    seed(source, 1, children=False)
    if mode == "cold-wal":
        cold_wal(source)
    with closing(sqlite3.connect(source, timeout=0)) as writer:
        if mode != "cold-wal":
            writer.execute(f"PRAGMA journal_mode={mode.removeprefix('hot-')}")
        with database.sqlite_snapshot(source, track=True) as snapshot:
            assert snapshot.cold_wal == (mode == "cold-wal")
            assert database_copy._preflight(snapshot.cursor, datetime.now(UTC))["users"] == 1
            # A commit made inside the snapshot window by a writer that is not the reader.
            writer.execute("UPDATE users SET username='later' WHERE id=1")
            if mode == "delete":
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    writer.commit()
                writer.rollback()
                assert not snapshot.changed()
            else:
                writer.commit()
                assert snapshot.changed()


@pytest.mark.sqlite_only
@pytest.mark.parametrize("mode", ["hot-wal", "delete"])
def test_snapshot_unchanged_without_commits(source, mode):
    seed(source, 1, children=False)
    with closing(sqlite3.connect(source)) as other:
        other.execute(f"PRAGMA journal_mode={mode.removeprefix('hot-')}")
        with database.sqlite_snapshot(source, track=True) as snapshot:
            database_copy._preflight(snapshot.cursor, datetime.now(UTC))
            assert not snapshot.changed()


@pytest.mark.sqlite_only
@pytest.mark.parametrize("mode", ["cold-wal", "delete"])
def test_snapshot_leaves_data_directory(source, mode):
    seed(source, 3)
    if mode == "cold-wal":
        cold_wal(source)
    else:
        with closing(sqlite3.connect(source)) as db:
            assert db.execute("PRAGMA journal_mode=delete").fetchone() == ("delete",)
    before = directory_state(source.parent)
    with database.sqlite_snapshot(source, track=True) as snapshot:
        database_copy._preflight(snapshot.cursor, datetime.now(UTC))
        assert not snapshot.changed()
    assert directory_state(source.parent) == before


@pytest.mark.parametrize("mode", ["cold-wal", "delete"])
def test_copy_leaves_data_directory(disposable_database, source, capsys, mode):
    seed(source, 3)
    if mode == "cold-wal":
        cold_wal(source)
    else:
        with closing(sqlite3.connect(source)) as db:
            assert db.execute("PRAGMA journal_mode=delete").fetchone() == ("delete",)
    before = directory_state(source.parent)
    run(capsys, "--from", str(source), "--yes")
    assert directory_state(source.parent) == before
    assert len(snapshot(disposable_database)["users"]) == 3


def test_source_commit_before_target_commit(disposable_database, source, capsys, monkeypatch):
    seed(source, 2)
    verify = database_copy._verify

    def commit_meanwhile(session, cursor, cutoff):
        verify(session, cursor, cutoff)
        # The running ASM commits after the copy has read and verified everything.
        with closing(sqlite3.connect(source)) as other:
            other.execute("UPDATE users SET username='later' WHERE id=1")
            other.commit()

    with closing(sqlite3.connect(source)) as holder:
        # Keep the WAL hot, as a running ASM does.
        holder.execute("PRAGMA journal_mode=wal")
        monkeypatch.setattr(database_copy, "_verify", commit_meanwhile)
        assert run(capsys, "--from", str(source), "--yes", code=1) == (
            f"{database_copy._SOURCE_CHANGED}\nThe newly created target schema remains empty."
        )
    assert_only_bookkeeping(disposable_database)


@pytest.mark.sqlite_only
def test_read_failure_after_preflight(source, mocker, capsys, caplog):
    mocker.patch.object(schema, "database_status", return_value=schema.DatabaseStatus("unused", None))
    mocker.patch.object(schema, "ensure_schema", return_value=None)
    mocker.patch.object(database, "migration_connection")
    mocker.patch.object(database_copy, "_transfer", side_effect=sqlite3.OperationalError("MARK_VALUE"))
    error = run(capsys, "--from", str(source), "--to", TARGET, "--yes", code=1)
    assert error == (
        "Copy failed while reading the SQLite database (OperationalError). Nothing was changed.\n"
        "The newly created target schema remains empty."
    )
    assert "MARK_VALUE" not in error + caplog.text


@pytest.mark.sqlite_only
def test_mysql_text_limit(source, capsys, monkeypatch, caplog):
    seed(source, 2)
    with closing(sqlite3.connect(source)) as db:
        # 40,000 characters, 80,000 bytes: the limit counts bytes.
        db.execute("UPDATE bans SET reason=? WHERE id=2", ("\u00e9" * 40000,))
        db.commit()
    with database.sqlite_reader(source) as cursor:
        assert database_copy._preflight(cursor, datetime.now(UTC))["bans"] == 2
    monkeypatch.setattr(database, "server_reader", lambda *_: pytest.fail("contacted server before preflight"))
    error = run(capsys, "--from", str(source), "--yes", "--to", "mysql://db/asm", code=1)
    assert error == "Cannot copy:\nbans.reason of row 2: text exceeds 65535 bytes (MySQL TEXT limit)"
    assert "\u00e9" not in error + caplog.text


def snapshot(engine):
    def normalise(value):
        if isinstance(value, datetime) and value.tzinfo:
            return value.astimezone(UTC).replace(tzinfo=None)
        return value

    with engine.connect() as conn:
        return {
            table.name: [
                tuple(normalise(value) for value in row)
                for row in conn.execute(select(table).order_by(*table.primary_key))
            ]
            for table in Base.metadata.sorted_tables
        }


def stored_control(engine):
    with engine.connect() as conn:
        return control_record.parse(conn.scalar(select(AppConfig.control).where(AppConfig.id == 0)))


def assert_only_bookkeeping(engine):
    """A failed copy may leave a new schema: its control row and nothing else."""
    rows = snapshot(engine)
    assert stored_control(engine) == control_record.new(control_record.FRESH)
    assert len(rows.pop("app_config")) == 1
    assert not any(rows.values())


def test_copy_and_authentication(disposable_database, source, app_client, monkeypatch, capsys):
    from passlib.context import CryptContext

    seed(source, 1)
    legacy = CryptContext(schemes=["pbkdf2_sha256"]).hash("legacy")
    with closing(sqlite3.connect(source)) as db:
        db.execute("UPDATE users SET password_hash=?, session_epoch=12 WHERE id=1", (legacy,))
        db.execute("UPDATE api_tokens SET revoked_at=created_at")
        db.execute(
            "INSERT INTO api_tokens (id, user_id, token_hash, name, created_at, is_read_only, max_read_bytes) "
            "SELECT 2, 1, 'another', name, created_at, 0, 100 FROM api_tokens"
        )
        db.execute(
            "INSERT INTO oidc_login_transactions VALUES (?, '2099-01-01 00:00:00', '2024-01-02 00:00:00')", ("a" * 64,)
        )
        db.execute("INSERT INTO oidc_login_transactions VALUES (?, '2001-01-01 00:00:00', NULL)", ("b" * 64,))
        db.commit()

    with monkeypatch.context() as patch:
        database.reset_engine_for_tests()
        patch.setenv("DATABASE_URL", f"sqlite:///{source}")
        cfg = config.load_config(force_reload=True)
        cfg["roles"] = [{"name": role, "type": "default"} for role in ("z", "a", "b")]
        save_config(cfg)
        member = users.create_user(
            "member",
            access.hash_password("test-password-1A"),
            allowed_roles=["z", "a", "b"],
            must_change_password=False,
        )
        assert member["default_role"] is None
        token, plaintext = api_tokens.create_token(member["id"], "before", False, 100)
        assert (
            app_client.post("/api/login", data={"username": "member", "password": "test-password-1A"}).status_code
            == 200
        )
        assert app_client.get("/api/me").json()["default_role"] == "a"
        expected = snapshot(database.get_engine())
        database.reset_engine_for_tests()
    assert len(expected["oidc_login_transactions"]) == 2
    expected["oidc_login_transactions"] = expected["oidc_login_transactions"][:1]
    result = run(capsys, "--from", str(source), "--yes")
    assert result == (
        "Copied and verified: users 2, user_roles 4, bans 1, api_tokens 3, user_identities 1, oidc_login_transactions 1.\n"
        "Connected MCP apps are not copied; users connect them again.\n"
        "The SQLite file was not changed. Start ASM with DATABASE_URL set to use the new database."
    )
    assert snapshot(disposable_database) == expected
    with disposable_database.connect() as conn:
        assert conn.execute(select(User.auth_generation, User.password_hash).where(User.id == 1)).one() == (
            None,
            legacy,
        )
    assert app_client.get("/api/me").json()["default_role"] == "a"
    assert access.authenticate_bearer("Bearer " + plaintext, lambda: cfg).token.id == token.id


def test_pending_link_row_survives_copy(disposable_database, source, capsys):
    """A 1.7.0 pending link (U+00A7 subject, expiry in last_login_at) is copied unchanged."""
    seed(source, 1, children=True)
    subject = "\u00a7pending:" + "a" * 64 + ":3"
    with closing(sqlite3.connect(source)) as db:
        db.execute(
            "UPDATE user_identities SET subject=?, email_at_link='p@corp.example', "
            "last_login_at='2030-01-01 00:00:00.000000' WHERE id=1",
            (subject,),
        )
        db.commit()
    run(capsys, "--from", str(source), "--yes")
    with disposable_database.connect() as conn:
        row = conn.execute(select(UserIdentity.subject, UserIdentity.email_at_link)).one()
    assert tuple(row) == (subject, "p@corp.example")


def _insert_grant(execute, user_id, refresh_hash):
    execute(
        "INSERT INTO oauth_grants (user_id, auth_generation, session_epoch, amr, client_id, client_kind, "
        "client_name, redirect_host, scope, resource, refresh_hash, refresh_successor_used, created_at, expires_at) "
        f"VALUES ({user_id}, 'gen', 0, 'oidc', 'https://claude.ai/client', 'known', 'Claude', 'claude.ai', "
        f"'mcp:read', 'https://asm.example/mcp', '{refresh_hash}', FALSE, '2030-01-01 00:00:00', '2030-01-08 00:00:00')"
    )


def test_oauth_grants_are_not_copied(disposable_database, source, capsys):
    """Connected MCP apps never move between databases; a replaced target loses its own."""
    seed(source, 1)
    with closing(sqlite3.connect(source)) as db:
        _insert_grant(db.execute, 1, "a" * 64)
        db.commit()
    args = ("--from", str(source), "--yes")
    assert "Connected MCP apps are not copied; users connect them again." in run(capsys, *args)
    with disposable_database.begin() as conn:
        assert conn.exec_driver_sql("SELECT COUNT(*) FROM oauth_grants").scalar_one() == 0
        assert conn.exec_driver_sql("SELECT COUNT(*) FROM users").scalar_one() == 1
        _insert_grant(conn.exec_driver_sql, 1, "b" * 64)
    run(capsys, *args, "--replace")
    with disposable_database.connect() as conn:
        assert conn.exec_driver_sql("SELECT COUNT(*) FROM oauth_grants").scalar_one() == 0
        assert conn.exec_driver_sql("SELECT COUNT(*) FROM api_tokens").scalar_one() == 1


def assert_next_ids(engine, minimum, *, empty_children=False):
    with engine.begin() as conn:
        user_id = conn.execute(
            User.__table__.insert().values(username="next", password_hash="hash", is_admin=False)
        ).inserted_primary_key[0]
        assert user_id > minimum
        if engine.name == "postgresql":
            assert user_id == minimum + 1
        for model, kwargs in (
            (UserRole, {"role_name": "role"}),
            (Ban, {"banned_until": 123.5, "banned_at": 100.5}),
            (ApiToken, {"token_hash": "next", "name": "next"}),
            (UserIdentity, {"issuer": "next", "subject": "next"}),
        ):
            statement = model.__table__.insert().values(user_id=user_id, **kwargs)
            new_id = conn.execute(statement).inserted_primary_key[0]
            assert new_id > (0 if empty_children else minimum)
            if engine.name == "postgresql":
                assert new_id == (1 if empty_children else minimum + 1)
        assert conn.execute(text("SELECT version_num FROM alembic_version")).all() == [("c200a001",)]


def test_replace_and_next_ids(disposable_database, source, capsys):
    seed(source, 10)
    args = ("--from", str(source), "--yes")
    run(capsys, *args)
    assert_next_ids(disposable_database, 10)
    assert run(capsys, *args, code=1) == (
        "The target database already has data (users 11, api_tokens 11). Pass --replace to delete it first."
    )
    run(capsys, *args, "--replace")
    assert_next_ids(disposable_database, 10)
    with closing(sqlite3.connect(source)) as db:
        for name in ("bans", "user_identities", "user_roles", "api_tokens"):
            db.execute(f"DELETE FROM {name}")
        db.commit()
    run(capsys, *args, "--replace")
    assert_next_ids(disposable_database, 10, empty_children=True)


def test_rollback_after_reset(disposable_database, source, capsys, monkeypatch):
    seed(source, 1000)
    args = ("--from", str(source), "--yes")
    run(capsys, *args)
    before = snapshot(disposable_database)
    with closing(sqlite3.connect(source)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("DELETE FROM users WHERE id > 10")
        db.commit()
    verify = database_copy._verify

    def change_after_reset(session, cursor, cutoff):
        session.execute(text("UPDATE users SET theme='changed' WHERE id=1"))
        verify(session, cursor, cutoff)

    monkeypatch.setattr(database_copy, "_verify", change_after_reset)
    assert run(capsys, *args, "--replace", code=1) == (
        "Copy verification failed for users (row 1, column theme). Nothing was changed."
    )
    assert snapshot(disposable_database) == before
    assert_next_ids(disposable_database, 1000)


def test_target_changed(disposable_database, source, capsys, monkeypatch):
    seed(source, 1)
    run(capsys, "--from", str(source), "--yes")
    prompts = []
    begin_write = database.begin_write

    def confirm(question):
        prompts.append(question)
        return "yes"

    def race(session):
        assert prompts
        with disposable_database.begin() as conn:
            conn.execute(
                text("INSERT INTO oidc_login_transactions (state_hash, expires_at) VALUES ('b', '2099-01-01 00:00:00')")
            )
        begin_write(session)

    monkeypatch.setattr(database, "begin_write", race)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", confirm)
    assert cli.main(["db", "copy", "--from", str(source), "--replace"]) == 1
    out, err = capsys.readouterr()
    assert out.strip() == (
        "Now in the target, to be deleted: users 1, user_roles 1, bans 1, api_tokens 1, user_identities 1, "
        "oidc_login_transactions 0.\nThe stored configuration of the target is deleted too: managed mode, generation 0."
    )
    assert err.strip() == (
        "The target database changed since you confirmed (oidc_login_transactions: 0 rows, now 1). "
        "Nothing was changed. Run the copy again."
    )
    assert len(prompts) == 1
    assert len(snapshot(disposable_database)["oidc_login_transactions"]) == 1


def test_new_target_gains_rows_before_lock(disposable_database, source, capsys, monkeypatch):
    seed(source, 1)
    schema.ensure_schema(explicit=True)
    begin_write = database.begin_write

    def race(session):
        with disposable_database.begin() as conn:
            conn.execute(User.__table__.insert().values(username="other", password_hash="hash", is_admin=False))
        begin_write(session)

    monkeypatch.setattr(database, "begin_write", race)
    assert run(capsys, "--from", str(source), "--yes", code=1) == (
        "The target database already has data (users 1, api_tokens 0). Pass --replace to delete it first."
    )
    with disposable_database.connect() as conn:
        assert conn.scalars(select(User.username)).all() == ["other"]


def test_batches(disposable_database, source, capsys, monkeypatch):
    seed(source, 1200, children=False)
    sizes = []

    def observe(conn, clause, multiparams, params, execution_options):
        if getattr(clause, "is_insert", False) and clause.table.name == "users":
            sizes.append(len(multiparams))

    event.listen(Engine, "before_execute", observe)
    try:
        # The explicit destination must win even with a broken default.
        monkeypatch.setenv("DATABASE_URL_FILE", str(source.parent / "missing"))
        target = disposable_database.url.render_as_string(hide_password=False)
        run(capsys, "--from", str(source), "--to", target, "--yes")
    finally:
        event.remove(Engine, "before_execute", observe)
    assert sizes == [500, 500, 200]
    assert len(snapshot(disposable_database)["users"]) == 1200


def test_write_diagnostic(disposable_database, source, capsys, caplog):
    seed(source, 2, prefix="MARK_USERNAME")

    def duplicate(conn, clause, multiparams, params, execution_options):
        if getattr(clause, "is_insert", False) and clause.table.name == "users":
            multiparams[1]["username"] = multiparams[0]["username"]

    event.listen(Engine, "before_execute", duplicate)
    try:
        error = run(capsys, "--from", str(source), "--yes", code=1)
    finally:
        event.remove(Engine, "before_execute", duplicate)
    assert error.startswith("Copy failed while writing users (rows 1–2): ")
    expected = "UniqueViolation, 23505" if disposable_database.name == "postgresql" else "IntegrityError, 1062"
    assert expected + ". Nothing was changed." in error
    assert "newly created target schema remains empty" in error
    assert "MARK_" not in error + caplog.text
    assert "Traceback" not in error
    assert_only_bookkeeping(disposable_database)


def _behind_message():
    return (
        "The target database is at revision c131a001; this ASM version needs c200a001. "
        "Run asm db migrate against it first, then run the copy again."
    )


@pytest.mark.sqlite_only
def test_behind_target_is_refused_before_any_write(source, mocker, capsys):
    mocker.patch.object(schema, "database_status", return_value=schema.DatabaseStatus("unused", "c131a001"))
    ensure = mocker.patch.object(schema, "ensure_schema")
    seed(source, 1)
    assert run(capsys, "--from", str(source), "--to", TARGET, "--yes", code=1) == _behind_message()
    ensure.assert_not_called()


def test_behind_server_target_stays_at_its_revision(disposable_database, source, capsys):
    """A 1.7.x target with data: refused with and without --replace, never migrated."""
    seed(source, 1)
    with disposable_database.begin() as conn:
        tables = schema._tables_at("c131a001")
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables if t.name in tables])
        conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY)")
        conn.exec_driver_sql("INSERT INTO alembic_version VALUES ('c131a001')")
        conn.execute(User.__table__.insert().values(username="kept", password_hash="hash", is_admin=False))
    for extra in ((), ("--replace",)):
        assert run(capsys, "--from", str(source), "--yes", *extra, code=1) == _behind_message()
    with disposable_database.connect() as conn:
        assert conn.execute(text("SELECT version_num FROM alembic_version")).all() == [("c131a001",)]
        assert "oauth_grants" not in sqlalchemy_inspect(conn).get_table_names()
        assert conn.execute(text("SELECT username FROM users")).scalars().all() == ["kept"]


def set_source_control(source, control, document=None):
    with closing(sqlite3.connect(source)) as db:
        db.execute("UPDATE app_config SET control=? WHERE id=0", (control.dump(),))
        if document is not None:
            db.execute(
                "INSERT INTO app_config (id, generation, schema_version, document, updated_at, updated_by) "
                "VALUES (1, 1, 2, ?, '2026-01-01 00:00:00', 'bootstrap')",
                (document,),
            )
        db.commit()


@pytest.mark.parametrize("prepared", [False, True], ids=["new", "prepared"])
def test_control_row_travels(disposable_database, source, capsys, prepared):
    """A target with nothing but its own control row is empty; the source's origin replaces it."""
    seed(source, 1)
    if prepared:
        schema.ensure_schema(explicit=True)
        assert stored_control(disposable_database) == control_record.new(control_record.FRESH)
    assert "app_config" not in run(capsys, "--from", str(source), "--yes")
    assert stored_control(disposable_database) == MANAGED
    # The copied database starts without further migration.
    assert schema.ensure_schema() == database.SCHEMA_HEAD


def test_initialized_target_needs_replace(disposable_database, source, capsys):
    """A configured target without accounts is not empty."""
    schema.ensure_schema(explicit=True)
    with disposable_database.begin() as conn:
        conn.execute(AppConfig.__table__.update().values(control=CONFIGURED.dump()))
        conn.execute(
            AppConfig.__table__.insert().values(
                id=1, generation=7, schema_version=2, document="{}", updated_by="bootstrap"
            )
        )
    before = snapshot(disposable_database)
    assert run(capsys, "--from", str(source), "--yes", code=1) == (
        "The target database already holds configuration. Pass --replace to delete it first."
    )
    assert snapshot(disposable_database) == before
    run(capsys, "--from", str(source), "--yes", "--replace")
    assert len(snapshot(disposable_database)["app_config"]) == 1
    assert stored_control(disposable_database) == MANAGED


@pytest.mark.sqlite_only
@pytest.mark.parametrize(
    "control,document,expected",
    [
        (
            CONFIGURED,
            None,
            "The source database holds configuration that cannot be copied: no configuration is stored. "
            "Nothing was changed.",
        ),
        (
            CONFIGURED,
            "{}",
            "The source database holds configuration that cannot be copied: stored document: schema_version must "
            "be 2. Nothing was changed.",
        ),
        (
            control_record.ControlRecord(
                "uninitialized", control_record.FRESH, downgrade_target=control_record.DOWNGRADE_TARGETS[0]
            ),
            None,
            "A schema downgrade of the source database did not finish. Finish it before copying.",
        ),
        (
            control_record.new(control_record.FRESH),
            None,
            "The source database has no recorded configuration mode yet. Start this ASM version once on the SQLite "
            "database, then run the copy again.",
        ),
    ],
    ids=["mode", "document", "downgrade", "uninitialized"],
)
def test_source_configuration_is_refused(source, capsys, monkeypatch, control, document, expected):
    set_source_control(source, control, document)
    monkeypatch.setattr(database, "server_reader", lambda *_: pytest.fail("contacted server before preflight"))
    assert run(capsys, "--from", str(source), "--yes", "--to", TARGET, code=1) == expected


@pytest.mark.sqlite_only
def test_limits_follow_the_column_type():
    limits = database_copy._TEXT_BYTES["mysql"]
    columns = AppConfig.__table__.c
    assert database_copy._convert(columns.generation, 2**63 - 1) == 2**63 - 1
    with pytest.raises(ValueError, match="signed 64-bit"):
        database_copy._convert(columns.generation, 2**63)
    with pytest.raises(ValueError, match="signed 32-bit"):
        database_copy._convert(columns.schema_version, 2**31)
    assert database_copy._convert(columns.document, "x" * 65536, limits) == "x" * 65536
    with pytest.raises(ValueError, match=r"16777215 bytes \(MySQL MEDIUMTEXT limit\)"):
        database_copy._convert(columns.document, "x" * 16777216, limits)
    with pytest.raises(ValueError, match=r"65535 bytes \(MySQL TEXT limit\)"):
        database_copy._convert(columns.control, "x" * 65536, limits)


def configure_source(source, monkeypatch, key=KEY_1, **protection):
    """Stored configuration with encrypted secrets and an SSE-C approval, as 2.0.0 wrote it."""
    stored = {**PINNED, "protection": {**PINNED["protection"], **protection}}
    set_source_control(source, CONFIGURED, json.dumps(stored))
    with closing(sqlite3.connect(source)) as db:
        db.execute("UPDATE app_config SET generation=5")
        db.commit()
    monkeypatch.delenv("ASM_CONFIG_KEY_FILE", raising=False)
    monkeypatch.setenv("ASM_CONFIG_KEY", key)
    return json.dumps(stored)


def configure_target(engine, generation=7):
    with engine.begin() as conn:
        conn.execute(AppConfig.__table__.delete())
        conn.execute(
            AppConfig.__table__.insert().values(
                id=0, generation=generation, control=CONFIGURED.dump(), updated_by="console"
            )
        )
        conn.execute(
            AppConfig.__table__.insert().values(
                id=1, generation=generation, schema_version=2, document="{}", updated_by="console"
            )
        )


def test_stored_configuration_travels_unchanged(disposable_database, source, capsys, monkeypatch):
    seed(source, 1)
    stored = configure_source(source, monkeypatch)
    monkeypatch.setenv("ASM_SSE_KEY_VAULT", "k" * 32)
    run(capsys, "--from", str(source), "--yes")
    with disposable_database.connect() as conn:
        rows = conn.execute(select(AppConfig.generation, AppConfig.document).order_by(AppConfig.id)).all()
    assert rows == [(5, None), (5, stored)]
    assert stored_control(disposable_database) == CONFIGURED
    # The same key opens the copy: nothing has to be entered or approved again.
    assert cli.main(["config", "status", "--json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert (status["generation"], status["key"]["state"], status["unavailable_roles"]) == ("5", "available", [])
    assert status["sse_roles"][0]["approved"] is True


@pytest.mark.sqlite_only
def test_configuration_is_not_copied_without_its_key(source, capsys, monkeypatch):
    configure_source(source, monkeypatch, KEY_2)
    monkeypatch.setattr(database, "server_reader", lambda *_: pytest.fail("contacted server before preflight"))
    args = ("--from", str(source), "--yes", "--to", TARGET)
    refused = run(capsys, *args, code=1)
    assert refused == (
        "The configuration key is missing or does not match the source database, so its credentials could not be "
        "read after the copy. Restore the matching key. If it is lost, run asm config recover first. Nothing was "
        "changed."
    )
    monkeypatch.setenv("ASM_CONFIG_KEY", "MARK_KEY")
    refused = run(capsys, *args, code=1)
    assert "ASM_CONFIG_KEY: key 1 is not a valid Fernet key" in refused and "MARK_KEY" not in refused


def test_a_role_nobody_can_use_is_copied_with_a_warning(disposable_database, source, capsys, monkeypatch):
    configure_source(source, monkeypatch, sse_roles={})
    assert cli.main(["db", "copy", "--from", str(source), "--yes"]) == 0
    warning = "Warning: role 'Vault' can't be used: the SSE-C connection is not approved\n"
    assert capsys.readouterr().err == warning


def test_a_key_changed_during_the_confirmation_stops_the_copy(disposable_database, source, capsys, monkeypatch):
    schema.ensure_schema(explicit=True)
    configure_target(disposable_database)
    configure_source(source, monkeypatch)

    def confirm(_question):
        monkeypatch.setenv("ASM_CONFIG_KEY", KEY_2)
        return "yes"

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", confirm)
    assert cli.main(["db", "copy", "--from", str(source), "--replace"]) == 1
    assert "The configuration key is missing or does not match the source database" in capsys.readouterr().err
    with disposable_database.connect() as conn:
        assert conn.execute(select(AppConfig.generation).order_by(AppConfig.id)).scalars().all() == [7, 7]


@pytest.mark.parametrize("changed", [False, True], ids=["same", "changed"])
def test_replacing_names_the_configuration_it_deletes(disposable_database, source, capsys, monkeypatch, changed):
    schema.ensure_schema(explicit=True)
    configure_target(disposable_database)

    def confirm(_question):
        if changed:
            configure_target(disposable_database, generation=8)
        return "yes"

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", confirm)
    assert cli.main(["db", "copy", "--from", str(source), "--replace"]) == int(changed)
    out, err = capsys.readouterr()
    assert "The stored configuration of the target is deleted too: database mode, generation 7.\n" in out
    if changed:
        assert err.rstrip() == (
            "The configuration in the target database changed since you confirmed. Nothing was changed. "
            "Run the copy again."
        )
        assert stored_control(disposable_database) == CONFIGURED
    else:
        assert stored_control(disposable_database) == MANAGED
