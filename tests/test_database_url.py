"""Database selection, driver arguments, startup refusals and connection diagnostics."""

import logging
import ssl
import traceback
from io import StringIO

import pytest
from dotenv import load_dotenv

from another_s3_manager import database, schema

PG = "postgresql://asm:p%40ss%2Fword@db/example"
MYSQL = "mysql://asm:p%40ss%2Fword@db/example"
PG_OVERRIDES = ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE")
UNFINISHED = "PostgreSQL and MySQL support is not complete in this build."
INVALID = "DATABASE_URL is not a valid database URL."


def _case_id(value):
    # Pytest prints node IDs in duration reports, even for passing cases.
    if isinstance(value, str) and "://" in value:
        return value.partition("://")[0]
    return None


@pytest.fixture(autouse=True)
def clear_engine(monkeypatch):
    database.reset_engine_for_tests()
    for key in PG_OVERRIDES:
        monkeypatch.delenv(key, raising=False)


@pytest.mark.parametrize("value", [None, ""])
def test_default_database_is_isolated_from_dotenv(monkeypatch, tmp_path, value):
    if value is not None:
        monkeypatch.setenv("DATABASE_URL", value)
    load_dotenv(stream=StringIO(f"DATABASE_URL={PG}\nDATABASE_URL_FILE=missing\n"), override=True)
    url = database.resolve_database_url()
    assert url.drivername == "sqlite"
    assert url.database == str(tmp_path / "data" / "another_s3_manager.db")


@pytest.mark.parametrize("path", ["relative/path.db", "/absolute/path.db"])
def test_sqlite_file_urls(monkeypatch, path):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{path}")
    assert database.get_engine().url.database == path


def test_file_wins_and_removes_newline(monkeypatch, tmp_path):
    secret = tmp_path / "url"
    secret.write_bytes((PG + "\r\n").encode())
    monkeypatch.setenv("DATABASE_URL", MYSQL)
    monkeypatch.setenv("DATABASE_URL_FILE", str(secret))
    url = database.get_engine().url
    assert database.database_target(url) == "postgresql://db:5432/example"
    assert url.password == "p@ss/word"


@pytest.mark.parametrize("content", [None, b"\xff", b"", b"\r\n"])
def test_bad_file_never_falls_back(monkeypatch, tmp_path, content):
    secret = tmp_path / "url"
    if content is not None:
        secret.write_bytes(content)
    monkeypatch.setenv("DATABASE_URL", MYSQL)
    monkeypatch.setenv("DATABASE_URL_FILE", str(secret))
    with pytest.raises(database.DatabaseError) as caught:
        database.get_engine()
    reason = "is empty" if content in (b"", b"\r\n") else "cannot be read"
    assert str(caught.value) == f"DATABASE_URL_FILE is set but the file {reason}."
    assert database._engine is None


@pytest.mark.parametrize("scheme", ["postgres", "postgresql", "postgresql+psycopg", "mysql", "mysql+pymysql"])
@pytest.mark.parametrize("port", [None, 15432])
def test_display_matches_real_connect_args(monkeypatch, scheme, port):
    mysql = scheme.startswith("mysql")
    suffix = f":{port}" if port else ""
    query = (
        "ssl_ca=ca&ssl_cert=cert&ssl_key=key&ssl_check_hostname=true&charset=utf8mb4"
        if mysql
        else "sslmode=verify-full&sslrootcert=ca&sslcert=cert&sslkey=key&application_name=asm"
    )
    monkeypatch.setenv("DATABASE_URL", f"{scheme}://user:p%40ss%2Fword@db{suffix}/example?connect_timeout=3&{query}")
    engine = database.get_engine()
    assert engine.url.drivername == ("mysql+pymysql" if mysql else "postgresql+psycopg")
    assert engine.hide_parameters
    assert engine.pool.size() == 5
    assert engine.pool.timeout() == 30
    args, kwargs = engine.dialect.create_connect_args(engine.url)
    assert not args
    assert kwargs["user"] == "user"
    assert kwargs["password"] == "p@ss/word"
    assert kwargs["port"] == (port or (3306 if mysql else 5432))
    assert kwargs["host"] == "db"
    assert int(kwargs["connect_timeout"]) == 3
    if mysql:
        assert kwargs["ssl"] == {"ca": "ca", "cert": "cert", "key": "key", "check_hostname": True}
        assert kwargs["charset"] == "utf8mb4"
        name = kwargs["database"]
    else:
        assert kwargs["sslmode"] == "verify-full"
        assert kwargs["application_name"] == "asm"
        name = kwargs["dbname"]
    assert name == "example"
    assert database.database_target(engine.url) == f"{engine.dialect.name}://{kwargs['host']}:{kwargs['port']}/{name}"


def test_mysql_forces_charset_and_keeps_ipv6_target(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "mysql://[::1]/example")
    engine = database.get_engine()
    _, kwargs = engine.dialect.create_connect_args(engine.url)
    assert kwargs["charset"] == "utf8mb4"
    assert kwargs["host"] == "::1"
    assert database.database_target(engine.url) == "mysql://[::1]:3306/example"


@pytest.mark.parametrize(
    "raw,reason",
    [
        ("invalid", INVALID),
        ("sqlite://host/example", INVALID),
        ("sqlite://", INVALID),
        ("sqlite:///:memory:", INVALID),
        ("postgres://db:bad/example", INVALID),
        ("mysql://db:0/example", INVALID),
        ("mysql://db:65536/example", INVALID),
        ("postgres://db:123/example\nsecond", INVALID),
        ("postgres://db/example?sslmode=a&sslmode=b", INVALID),
        ("postgresql:///example", "DATABASE_URL must name a host and a database."),
        ("mysql://user@/example", "DATABASE_URL must name a host and a database."),
        ("postgres://db", "DATABASE_URL must name a host and a database."),
        ("mysql://db/", "DATABASE_URL must name a host and a database."),
        (
            "oracle://db/example",
            "DATABASE_URL uses the unsupported scheme 'oracle'. Supported: sqlite, postgresql, mysql.",
        ),
        (MYSQL + "?charset=latin1", "DATABASE_URL sets a charset other than utf8mb4. Remove the charset parameter."),
    ],
    ids=_case_id,
)
def test_invalid_urls(monkeypatch, raw, reason):
    monkeypatch.setenv("DATABASE_URL", raw)
    with pytest.raises(database.DatabaseError) as caught:
        database.resolve_database_url()
    assert str(caught.value) == reason


@pytest.mark.parametrize("scheme,driver", [("postgresql", "psycopg2"), ("postgresql", "asyncpg"), ("mysql", "mysqldb")])
def test_other_drivers_refused(monkeypatch, scheme, driver):
    monkeypatch.setenv("DATABASE_URL", f"{scheme}+{driver}://db/example")
    with pytest.raises(database.DatabaseError) as caught:
        database.resolve_database_url()
    assert str(caught.value) == (
        f"DATABASE_URL names the driver '{driver}'. ASM ships psycopg for PostgreSQL and PyMySQL for MySQL: "
        "use postgresql:// or mysql://."
    )


@pytest.mark.parametrize(
    "url,parameter",
    [
        (PG, "host"),
        (PG, "port"),
        (PG, "dbname"),
        (PG, "user"),
        (PG, "options"),
        (PG, "ssl_ca"),
        (MYSQL, "unix_socket"),
        (MYSQL, "read_default_file"),
        (MYSQL, "database"),
        (MYSQL, "sslmode"),
        ("sqlite:///file.db", "uri"),
    ],
    ids=_case_id,
)
def test_parameter_refusal_only_names_the_key(monkeypatch, url, parameter):
    monkeypatch.setenv("DATABASE_URL", f"{url}?{parameter}=PRIVATE")
    with pytest.raises(database.DatabaseError) as caught:
        database.resolve_database_url()
    assert str(caught.value).startswith(f"DATABASE_URL has the unsupported parameter '{parameter}'. Supported for ")
    assert "PRIVATE" not in str(caught.value)


def test_blank_encoded_override_is_not_dropped(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", PG + "?%68ost=")
    with pytest.raises(database.DatabaseError, match="unsupported parameter 'host'"):
        database.resolve_database_url()


@pytest.mark.parametrize("name", PG_OVERRIDES)
def test_libpq_overrides_apply_only_to_postgres(monkeypatch, name):
    monkeypatch.setenv(name, "PRIVATE")
    monkeypatch.setenv("DATABASE_URL", PG)
    with pytest.raises(database.DatabaseError) as caught:
        database.resolve_database_url()
    assert str(caught.value) == (
        f"{name} is set in the environment and would override the server named in DATABASE_URL. Unset it."
    )
    monkeypatch.setenv("DATABASE_URL", MYSQL)
    assert database.resolve_database_url().drivername == "mysql+pymysql"
    monkeypatch.delenv("DATABASE_URL")
    assert database.resolve_database_url().drivername == "sqlite"


@pytest.mark.parametrize(
    "raw,reason",
    [(PG, UNFINISHED), (MYSQL, UNFINISHED), ("invalid:p%40ss%2Fword", INVALID)],
    ids=["postgresql", "mysql", "malformed"],
)
def test_startup_refuses_before_connect_or_migration(monkeypatch, mocker, caplog, raw, reason):
    from another_s3_manager import main

    monkeypatch.setenv("DATABASE_URL", raw)
    create = mocker.patch.object(database, "create_engine")
    migrate = mocker.patch.object(main, "_run_alembic_upgrade")
    monkeypatch.setattr(main.logger, "disabled", False)
    monkeypatch.setattr(main.logger, "handlers", [caplog.handler])
    monkeypatch.setattr(main.logger, "propagate", False)
    with pytest.raises(SystemExit) as caught:
        main.run_startup_tasks()
    assert caught.value.code == 1
    create.assert_not_called()
    migrate.assert_not_called()
    critical = [r for r in caplog.records if r.levelno == logging.CRITICAL]
    assert [r.getMessage() for r in critical] == [reason]
    assert critical[0].exc_info is None
    for marker in (raw, "p@ss/word", "p%40ss%2Fword"):
        assert marker not in str([vars(r) for r in caplog.records])


def test_secret_change_cannot_migrate_a_different_file(monkeypatch, tmp_path):
    secret = tmp_path / "url"
    secret.write_text(f"sqlite:///{tmp_path / 'first.db'}")
    monkeypatch.setenv("DATABASE_URL_FILE", str(secret))
    schema.check_startup_database()
    second = tmp_path / "second.db"
    secret.write_text(f"sqlite:///{second}")
    with pytest.raises(schema.DatabaseStartupError, match="DATABASE_URL_FILE changed"):
        schema.ensure_schema()
    assert not second.exists()


def test_alembic_cannot_reach_a_server(monkeypatch, mocker):
    monkeypatch.setenv("DATABASE_URL", PG)
    create = mocker.patch.object(database, "create_engine")
    with pytest.raises(schema.DatabaseStartupError) as caught:
        schema.ensure_schema()
    assert str(caught.value) == UNFINISHED
    with pytest.raises(database.DatabaseError, match=UNFINISHED):
        database.migration_connection()
    create.assert_not_called()


def test_sessions_cannot_bypass_startup_refusal(monkeypatch, mocker):
    monkeypatch.setenv("DATABASE_URL", MYSQL)
    connect = mocker.patch.object(database.get_engine().dialect, "connect")
    with pytest.raises(database.DatabaseError, match=UNFINISHED), database.session_scope():
        pytest.fail("A server session was created before server bootstrap is supported")
    connect.assert_not_called()


@pytest.mark.parametrize("url", [PG, MYSQL], ids=_case_id)
def test_failed_connection_redacts_before_pool_logging(monkeypatch, caplog, url):
    monkeypatch.setenv("DATABASE_URL", url)
    markers = (url, "p@ss/word", "p%40ss%2Fword", "TLS PRIVATE DIAGNOSTIC")

    def fail(*args, **kwargs):
        if url == PG:
            logging.getLogger("psycopg").debug("connection failed: %s", markers)
        raise ssl.SSLError(" ".join(markers))

    with caplog.at_level(logging.DEBUG), caplog.at_level(logging.DEBUG, logger="psycopg"):
        engine = database.get_engine()
        monkeypatch.setattr(engine.dialect, "connect", fail)
        with pytest.raises(database.DatabaseError) as caught:
            engine.connect()
    assert "SSLError" in str(caught.value)
    output = "".join(traceback.format_exception(caught.value)) + str([vars(r) for r in caplog.records])
    for marker in markers:
        assert marker not in output


@pytest.mark.parametrize(
    "url,answers,reason",
    [
        (PG, [("149999", "14.99", "UTF8")], "PostgreSQL 14.99 is not supported. ASM needs PostgreSQL 15 or newer."),
        (
            PG,
            [("150000", "15.0", "LATIN1")],
            "The PostgreSQL database uses the encoding LATIN1. ASM needs a UTF8 database.",
        ),
        (
            MYSQL,
            [("5.5.5-11.4-MariaDB",)],
            "MariaDB is not supported (the server reports 5.5.5-11.4-MariaDB). Use MySQL 8.4 or newer, PostgreSQL 15 or newer, or the default SQLite.",
        ),
        (MYSQL, [("8.3.99",)], "MySQL 8.3.99 is not supported. ASM needs MySQL 8.4 or newer."),
        (MYSQL, [("8.4.0",), (8192,)], "MySQL innodb_page_size is 8192. ASM needs 16384 or larger."),
    ],
    ids=["old-postgres", "encoding", "mariadb", "old-mysql", "page-size"],
)
def test_server_refusals_close_connection_before_dialect_init(monkeypatch, mocker, url, answers, reason):
    monkeypatch.setenv("DATABASE_URL", url)
    engine = database.get_engine()
    connect = mocker.patch.object(engine.dialect, "connect")
    conn = connect.return_value
    cursor = conn.cursor.return_value.__enter__.return_value
    cursor.fetchone.side_effect = answers
    with pytest.raises(database.DatabaseError) as caught:
        engine.connect()
    assert str(caught.value) == reason
    conn.close.assert_called_once()
    conn.commit.assert_not_called()
