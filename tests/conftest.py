import importlib
import json
import logging
import logging.config
import os
import re
import uuid
from typing import Any, Dict

import pytest

# Ensure required environment variables exist for modules that import on load
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
# TestClient talks to "http://testserver" which is not HTTPS — Set-Cookie with the
# Secure flag is dropped by the cookie jar, breaking every cookie-auth test.
# Mirror the local-dev convention: tests run over plain HTTP, so disable Secure.
os.environ.setdefault("COOKIE_SECURE", "false")

# Some test modules import database during collection, before fixtures run.
DATABASE_AND_STORAGE_ENV_NAMES = (
    "DATABASE_URL",
    "DATABASE_URL_FILE",
    "ASM_DB_MIGRATE_ON_START",
    "ASM_ALLOWED_STORAGE_ORIGINS",
)
for name in DATABASE_AND_STORAGE_ENV_NAMES:
    os.environ.pop(name, None)


DB_ENGINE_FILES = {
    "tests/test_cli_db_copy.py",
    "tests/test_cli_db.py",
    "tests/test_database_url.py",
    "tests/test_db_engine_sanity.py",
    "tests/test_schema_bootstrap.py",
    "tests/test_schema_migration_lock.py",
    "tests/test_schema_upgrade.py",
    "tests/test_database_write_lock.py",
    "tests/test_startup_database.py",
    "tests/access/test_access_account_tokens.py",
    "tests/access/test_access_password_reset_tokens.py",
    "tests/access/test_access_identity_exactness.py",
    "tests/access/test_access_bans.py",
    "tests/access/test_access_oidc_transactions.py",
    "tests/access/test_access_oidc_identities.py",
    "tests/access/test_access_oidc_identity.py",
    "tests/access/test_access_sso_freshness.py",
    "tests/access/test_access_authenticate_bearer.py",
    "tests/access/test_access_authenticate_session.py",
    "tests/access/test_access_account_identity.py",
    "tests/access/test_access_sso_link_actions.py",
    "tests/access/test_access_sso_link_consume.py",
    "tests/access/test_access_tokens_actor_recheck.py",
    "tests/access/test_access_personal_tokens.py",
    "tests/test_users.py",
    "tests/test_api_tokens.py",
    "tests/test_role_grants.py",
    "tests/test_web_user_lifecycle.py",
    "tests/test_default_role.py",
    "tests/access/test_access_configuration_races.py",
    "tests/test_storage_attempts.py",
    "tests/configuration/test_bootstrap.py",
    "tests/test_startup_configuration.py",
    "tests/configuration/test_configuration_publisher.py",
    "tests/configuration/test_configuration_snapshot.py",
    "tests/test_cli_config.py",
}
DB_ENGINE_REQUIRED = {
    "tests/test_cli_db_copy.py::test_copy_and_authentication",
    "tests/test_cli_db_copy.py::test_replace_and_next_ids",
    "tests/test_cli_db_copy.py::test_rollback_after_reset",
    "tests/test_cli_db_copy.py::test_target_changed",
    "tests/test_cli_db_copy.py::test_batches",
    "tests/test_cli_db_copy.py::test_pending_link_row_survives_copy",
    "tests/test_cli_db_copy.py::test_write_diagnostic",
    "tests/test_cli_db_copy.py::test_journal_snapshot[wal]",
    "tests/test_cli_db_copy.py::test_journal_snapshot[delete]",
    "tests/test_cli_db_copy.py::test_source_commit_before_target_commit",
    "tests/test_cli_db_copy.py::test_copy_leaves_data_directory[cold-wal]",
    "tests/test_cli_db_copy.py::test_copy_leaves_data_directory[delete]",
    "tests/test_cli_db.py::test_database_commands",
    "tests/test_cli_db_copy.py::test_oauth_grants_are_not_copied",
    "tests/test_cli_db_copy.py::test_behind_server_target_stays_at_its_revision",
    "tests/test_schema_upgrade.py::test_damaged_previous_release_gets_the_backup_advice",
    "tests/test_schema_upgrade.py::test_upgrade_from_previous_release",
    "tests/test_schema_upgrade.py::test_explicit_migrate_upgrades_previous_release",
    "tests/test_schema_upgrade.py::test_downgrade_round_trip",
    "tests/test_schema_upgrade.py::test_downgrade_refuses_a_fresh_database",
    "tests/test_schema_upgrade.py::test_upgrade_records_the_origin[users]",
    "tests/test_schema_upgrade.py::test_upgrade_records_the_origin[empty]",
    "tests/test_schema_upgrade.py::test_fresh_database_records_fresh",
    "tests/test_schema_upgrade.py::test_downgrade_to_previous_release",
    *{
        f"tests/test_schema_upgrade.py::test_downgrade_checks_the_catalog_before_the_drop[{target}]"
        for target in ("c180a001", "c131a001")
    },
    "tests/test_schema_upgrade.py::test_interrupted_fresh_start_is_still_empty",
    *{
        f"tests/test_schema_upgrade.py::test_interrupted_upgrade[{case}]"
        for case in ("created", "control-before", "control-after", "revision-before", "revision-after")
    },
    *{
        f"tests/test_schema_upgrade.py::test_interrupted_downgrade[{case}-{target}]"
        for case in ("mark-before", "mark-after", "revision-before", "revision-after", "drop-before", "drop-after")
        for target in ("c180a001", "c131a001")
    },
    *{
        f"tests/test_schema_upgrade.py::test_interrupted_upgrade_over_two_revisions[{case}]"
        for case in (
            "grants-created",
            "grants-index",
            "grants-revision-before",
            "grants-revision-after",
            "config-created",
            "config-control",
            "config-revision-before",
            "config-revision-after",
        )
    },
    *{
        f"tests/test_schema_upgrade.py::test_interrupted_downgrade_of_the_grants[{case}]"
        for case in ("grants-before", "grants-after", "revision-before", "revision-after")
    },
    *{
        f"tests/test_schema_upgrade.py::test_missing_grants_are_damage_without_the_exact_mark[{case}]"
        for case in ("no-table", "c180a001", "c131a001")
    },
    *{
        f"tests/test_schema_upgrade.py::test_the_schema_step_leaves_the_configuration_state_alone[{case}]"
        for case in ("database", "managed", "no-document", "document-without-mode")
    },
    "tests/test_cli_db_copy.py::test_control_row_travels[new]",
    "tests/test_cli_db_copy.py::test_control_row_travels[prepared]",
    "tests/test_cli_db_copy.py::test_initialized_target_needs_replace",
    "tests/test_cli_db_copy.py::test_stored_configuration_travels_unchanged",
    "tests/test_cli_db_copy.py::test_replacing_names_the_configuration_it_deletes[changed]",
    "tests/test_cli_config.py::test_nothing_changes_before_a_start_recorded_the_authority",
    "tests/test_cli_config.py::test_switching_to_managed_and_back",
    "tests/test_schema_upgrade.py::test_downgrade_needs_the_current_export",
    "tests/test_schema_upgrade.py::test_downgrade_from_managed_mode",
    *{
        f"tests/test_schema_upgrade.py::test_interrupted_downgrade_keeps_the_configuration[{case}-{target}]"
        for case in ("mark-before", "mark-after", "revision-before", "revision-after", "drop-before", "drop-after")
        for target in ("c180a001", "c131a001")
    },
    *{
        f"tests/test_schema_upgrade.py::test_interrupted_downgrade_keeps_the_configuration[{case}-c131a001]"
        for case in ("grants-after", "second-revision-after")
    },
    "tests/test_cli_db.py::test_server_rejects_sqlite_history",
    *{
        f"tests/test_cli_db.py::test_broken_schema[{case}]"
        for case in ("partial", "missing", "unknown", "zero", "multiple")
    },
    "tests/test_db_engine_sanity.py::test_db_engine_sanity",
    "tests/access/test_access_oidc_identity.py::test_identity_and_username_races_have_no_ghosts",
    "tests/access/test_access_oidc_identity.py::test_collision_preserves_case_insensitive_local_admin",
    "tests/test_schema_bootstrap.py::test_create_and_restart",
    *{
        f"tests/test_schema_bootstrap.py::test_broken_state[{case}]"
        for case in (
            "empty-users",
            "populated-users",
            "zero",
            "zero-empty-users",
            "zero-populated-users",
            "multiple",
            "missing",
            "unknown",
            "sqlite-revision",
        )
    },
    "tests/test_schema_migration_lock.py::test_concurrent_bootstrap",
    "tests/test_schema_migration_lock.py::test_held_lock_times_out",
    "tests/test_schema_migration_lock.py::test_failure_releases_lock",
    "tests/test_database_write_lock.py::test_process_writers",
    "tests/test_database_write_lock.py::test_lock_timeout",
    *{f"tests/test_database_write_lock.py::test_writer_waits[{case}]" for case in ("commit", "rollback", "disconnect")},
    *{f"tests/test_database_write_lock.py::test_invalid_head[{case}]" for case in ("zero", "multiple", "wrong")},
}
_MYSQL_REQUIRED = {
    "tests/test_cli_db.py::test_mysql_requires_innodb",
    "tests/test_database_write_lock.py::test_metadata_timeout",
    "tests/test_database_write_lock.py::test_requires_innodb[users]",
    "tests/test_database_write_lock.py::test_requires_innodb[alembic_version]",
    "tests/test_schema_migration_lock.py::test_get_lock_refusal[zero]",
    "tests/test_schema_migration_lock.py::test_get_lock_refusal[null]",
}
_engine_url = None
_engine_passed = set()


def _checked_test_url():
    raw = os.environ.get("ASM_TEST_DATABASE_URL")
    if raw is None:
        if "ASM_TEST_EXPECT_DIALECT" in os.environ:
            raise pytest.UsageError("Expected a server dialect but ASM_TEST_DATABASE_URL is missing")
        return None
    from another_s3_manager import database

    with pytest.MonkeyPatch.context() as patch:
        patch.delenv("DATABASE_URL_FILE", raising=False)
        patch.setenv("DATABASE_URL", raw)
        try:
            if not raw:
                raise pytest.UsageError("Empty ASM_TEST_DATABASE_URL")
            url = database.resolve_database_url()
        except database.DatabaseError:
            raise pytest.UsageError("Invalid ASM_TEST_DATABASE_URL") from None
    dialect = url.get_backend_name()
    if dialect not in {"postgresql", "mysql"} or not re.fullmatch(r"asm_test_[a-zA-Z0-9_]+", url.database):
        raise pytest.UsageError("Engine tests require an asm_test_ server database")
    if os.environ.get("ASM_TEST_EXPECT_DIALECT", dialect) != dialect:
        raise pytest.UsageError("Unexpected engine dialect")
    return url


def _required():
    return DB_ENGINE_REQUIRED | (_MYSQL_REQUIRED if _engine_url.get_backend_name() == "mysql" else set())


def pytest_configure(config):
    global _engine_url
    # A main import (including during collection) can reload a developer's .env.
    # Keep URL selection explicit even across repeated imports in startup tests.
    from dotenv.main import DotEnv

    original = DotEnv.parse
    excluded = {*DATABASE_AND_STORAGE_ENV_NAMES, "ASM_TEST_DATABASE_URL", "ASM_TEST_EXPECT_DIALECT"}

    def load_isolated(dotenv):
        for key, value in original(dotenv):
            if key not in excluded:
                yield key, value

    patch = pytest.MonkeyPatch()
    patch.setattr(DotEnv, "parse", load_isolated)
    config.add_cleanup(patch.undo)
    _engine_url = _checked_test_url()
    _engine_passed.clear()


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    for item in items:
        if item.nodeid.partition("::")[0] in DB_ENGINE_FILES and not item.get_closest_marker("sqlite_only"):
            item.add_marker(pytest.mark.db_engine)


def pytest_collection_finish(session):
    if _engine_url is not None:
        missing = _required() - {item.nodeid for item in session.items if item.get_closest_marker("db_engine")}
        if missing:
            pytest.exit(f"Missing or deselected required engine tests: {sorted(missing)}", returncode=1)


def pytest_runtest_logreport(report):
    if _engine_url is not None and report.when == "call" and report.passed and report.nodeid in _required():
        _engine_passed.add(report.nodeid)


def pytest_sessionfinish(session, exitstatus):
    if exitstatus or session.config.option.collectonly:
        return
    if _engine_url is not None:
        missing = _required() - _engine_passed
        if missing:
            pytest.exit(f"Required engine tests did not pass: {sorted(missing)}", returncode=1)


@pytest.fixture(scope="session")
def server_schema():
    if _engine_url is None:
        pytest.skip("No ASM_TEST_DATABASE_URL configured")
    from another_s3_manager import database, schema

    database.reset_engine_for_tests()
    with pytest.MonkeyPatch.context() as patch:
        patch.delenv("DATABASE_URL_FILE", raising=False)
        patch.setenv("DATABASE_URL", _engine_url.render_as_string(hide_password=False))
        schema.ensure_schema()
    return _engine_url


def _clear_engine_tables(engine):
    from another_s3_manager import control_record, database, schema
    from another_s3_manager.models import Base

    if engine.url != _engine_url:
        pytest.fail("Refusing to clear an unexpected database")
    with engine.begin() as conn:
        mysql = conn.dialect.name == "mysql"
        actual = conn.exec_driver_sql("SELECT DATABASE()" if mysql else "SELECT current_database()").scalar_one()
        if actual != _engine_url.database:
            pytest.fail("Connected to an unexpected database")
        if conn.exec_driver_sql("SELECT version_num FROM alembic_version").all() != [(database.SCHEMA_HEAD,)]:
            pytest.fail("Server test database is not at head")
        _truncate(conn, [t.name for t in reversed(Base.metadata.sorted_tables)])
        # A schema at head always has its control row.
        schema.insert_control(conn, control_record.LEGACY_DATABASE)


def _truncate(conn, tables):
    if conn.dialect.name != "mysql":
        # A leaked transaction holding a table lock must fail the test, not hang the job.
        conn.exec_driver_sql("SET LOCAL lock_timeout = '10s'")
        conn.exec_driver_sql(f"TRUNCATE TABLE {', '.join(tables)} RESTART IDENTITY")
        return
    # MySQL refuses TRUNCATE of a referenced parent even with empty children.
    conn.exec_driver_sql("SET SESSION FOREIGN_KEY_CHECKS = 0")
    try:
        for name in tables:
            conn.exec_driver_sql(f"TRUNCATE TABLE {name}")
    finally:
        conn.exec_driver_sql("SET SESSION FOREIGN_KEY_CHECKS = 1")


@pytest.fixture
def disposable_database(server_schema, monkeypatch, isolated_environment):
    """DDL and contention tests never modify the shared session schema."""
    from another_s3_manager import database

    name = "asm_test_" + uuid.uuid4().hex
    url = server_schema.set(database=name)
    with database.get_engine().connect().execution_options(isolation_level="AUTOCOMMIT") as admin:
        admin.exec_driver_sql(f"CREATE DATABASE {name}")
        try:
            database.reset_engine_for_tests()
            monkeypatch.setenv("DATABASE_URL", url.render_as_string(hide_password=False))
            yield database.get_engine()
        finally:
            database.reset_engine_for_tests()
            # FORCE (PostgreSQL 13+) ends sessions a failed test left open on the database.
            force = " WITH (FORCE)" if admin.dialect.name == "postgresql" else ""
            admin.exec_driver_sql(f"DROP DATABASE {name}{force}")


# Every unnumbered s3manager variable plus S3MANAGER_COMPAT (numbered S3_<n>_* are cleared by prefix).
S3MANAGER_ENV_NAMES = (
    "S3MANAGER_COMPAT",
    "ENDPOINT",
    "REGION",
    "ACCESS_KEY_ID",
    "SECRET_ACCESS_KEY",
    "USE_IAM",
    "IAM_ENDPOINT",
    "USE_SSL",
    "SKIP_SSL_VERIFICATION",
    "SIGNATURE_TYPE",
    "BUCKET_LOOKUP",
    "PRESIGN_URL",
    "BUCKETS",
    "ALLOW_DELETE",
    "LIST_RECURSIVE",
    "SHOW_VERSIONS",
    "SHOW_METADATA",
    "BUCKET_NAME",
    "SSE_TYPE",
    "SSE_KEY",
    "TIMEOUT",
    "ROOT_URL",
)


def _default_config() -> Dict[str, Any]:
    return {
        "roles": [{"name": "Default", "type": "default", "description": "Use default AWS credentials"}],
        "enable_lazy_loading": True,
        "max_file_size": 100 * 1024 * 1024,
        "disable_deletion": False,
    }


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch, tmp_path, request):
    """
    Prepare isolated environment for each test:
    - Temporary config file and SQLite-backed data directory
    - Environment variables required by the app
    - Reset module-level caches
    """
    # Snapshot logging for fixture setup and teardown only. Test bodies must
    # observe the real effects of production startup and Alembic fileConfig.
    root_logger = logging.getLogger()
    handlers = list(root_logger.handlers)
    level = root_logger.level
    states = [
        (logger, logger.disabled, logger.level, logger.propagate, list(logger.handlers))
        for logger in logging.Logger.manager.loggerDict.values()
        if isinstance(logger, logging.Logger)
    ]

    def restore_logging():
        root_logger.handlers = handlers
        root_logger.setLevel(level)
        for logger, disabled, logger_level, propagate, logger_handlers in states:
            logger.disabled = disabled
            logger.setLevel(logger_level)
            logger.propagate = propagate
            logger.handlers = logger_handlers

    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(_default_config()))

    data_dir = tmp_path / "data"
    data_dir.mkdir()

    monkeypatch.setenv("S3_FILE_MANAGER_CONFIG", str(config_path))
    monkeypatch.setenv("DATA_DIR", str(data_dir))
    monkeypatch.setenv("ADMIN_PASSWORD", "admin123")
    # The file stays the authority unless a test chooses otherwise (`settings_store.import_settings`).
    monkeypatch.setenv("ASM_CONFIG_MODE", "managed")
    monkeypatch.delenv("ASM_CONFIG_KEY", raising=False)
    monkeypatch.delenv("ASM_CONFIG_KEY_FILE", raising=False)
    # A developer or CI runner with ADMIN_PASSWORD_FORCE set in their real environment would
    # otherwise silently change the behavior of every test in the suite (several tests already
    # delenv this by hand -- this makes the whole suite hermetic, not just the ones that noticed).
    for name in (
        *DATABASE_AND_STORAGE_ENV_NAMES,
        "OIDC_ISSUER",
        "OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET",
        "OIDC_CLIENT_SECRET_FILE",
        "PUBLIC_URL",
        "OIDC_ALLOWED_PRIVATE_ORIGINS",
        "OIDC_ALLOW_INSECURE_HTTP",
        "LOCAL_LOGIN",
        "MCP_OAUTH_ENABLED",
    ):
        monkeypatch.delenv(name, raising=False)
    # URL unit tests supply their own synthetic targets and never use a service.
    server = (
        _engine_url is not None
        and request.node.get_closest_marker("db_engine")
        and request.node.nodeid.partition("::")[0] != "tests/test_database_url.py"
    )
    if server:
        url = request.getfixturevalue("server_schema")
        monkeypatch.setenv("DATABASE_URL", url.render_as_string(hide_password=False))
    from another_s3_manager.access.oidc import discovery

    discovery._discovery = None
    # MCP OAuth (1.8.0) keeps pending requests, codes, limits and CIMD documents in memory.
    from another_s3_manager.access.oauth import cimd, limits, pending

    pending.store.reset()
    limits.authorize_limiter.reset()
    limits.token_limiter.reset()
    limits.token_ip_limiter.reset()
    limits.revoke_limiter.reset()
    cimd.reset()
    cimd._transport = None
    monkeypatch.delenv("ADMIN_PASSWORD_FORCE", raising=False)
    # Sub-path hosting (ASM-86): a runner's BASE_PATH must never move every route.
    monkeypatch.delenv("BASE_PATH", raising=False)
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    # s3manager compatibility (ASM-62): a runner's environment must never activate it.
    for name in list(os.environ):
        if name.startswith("S3_") and name[3:4].isdigit():
            monkeypatch.delenv(name, raising=False)
    for name in S3MANAGER_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    # Named SSE-C key variables (ASM-85): a runner's key must never reach a test role.
    for name in list(os.environ):
        if name.startswith("ASM_SSE_KEY_"):
            monkeypatch.delenv(name, raising=False)

    # Reload modules that cache file paths or config to ensure isolation
    import another_s3_manager.config as config_module
    import another_s3_manager.constants as constants
    import another_s3_manager.database as database_module
    import another_s3_manager.s3_client as s3_client_module
    import another_s3_manager.users as users_module

    importlib.reload(constants)
    importlib.reload(database_module)
    importlib.reload(config_module)
    # Repositories resolve the database through its stable module globals. Do not
    # reload Access users: config/main may retain the one role_grants_lock.
    from another_s3_manager.access import service

    service._login_attempts.clear()
    importlib.reload(users_module)
    importlib.reload(s3_client_module)

    # An installation that was upgraded: tests use storage on private addresses.
    config_module._managed_compatibility = True
    s3_client_module._s3_clients_cache.clear()

    # Only the SQLite fixture builds a fresh schema from metadata per test.
    database_module.reset_engine_for_tests()
    from another_s3_manager.models import Base
    from tests import settings_store

    if server:
        _clear_engine_tables(database_module.get_engine())
    else:
        Base.metadata.create_all(database_module.get_engine())
        settings_store.record_origin()

    restore_logging()
    try:
        yield
    finally:
        database_module.reset_engine_for_tests()
        restore_logging()
    # Cleanup of files is handled by tmp_path fixture automatically


@pytest.fixture
def stored_settings(monkeypatch, isolated_environment):
    """Database mode: the test's config.json was imported, as the first start of 2.0 does it."""
    from tests.settings_store import import_settings

    import_settings(monkeypatch)


@pytest.fixture
def alice_with_token():
    """Insert a user 'alice_proto' with the 'Default' role and return (user_id, plaintext_token).

    Shared across test_mcp_tools.py and test_mcp_protocol.py.  Requires the
    isolated_environment fixture to have already set up the SQLite database.
    """
    from another_s3_manager import api_tokens as svc
    from another_s3_manager.database import session_scope
    from another_s3_manager.models import User, UserRole

    with session_scope() as session:
        user = User(username="alice_proto", password_hash="x", is_admin=False)
        session.add(user)
        session.flush()
        role = UserRole(user_id=user.id, role_name="Default")
        session.add(role)
        session.flush()
        uid = user.id

    _, plaintext = svc.create_token(uid, "proto-test", is_read_only=False, max_read_bytes=10_485_760)
    return uid, plaintext


@pytest.fixture
def app_client(monkeypatch):
    """
    Provide a FastAPI TestClient with a fresh instance of the app.
    """
    from fastapi.testclient import TestClient

    import another_s3_manager.main as main

    # Reload main to ensure it picks up the isolated environment
    importlib.reload(main)

    client = TestClient(main.app)
    return client


@pytest.fixture
def fake_s3_client():
    """
    Provide a simple fake S3 client for unit tests that interact with boto3.
    """

    class FakePaginator:
        def __init__(self, pages):
            self._pages = pages

        def paginate(self, **kwargs):
            for page in self._pages:
                yield page

    class FakeS3Client:
        def __init__(self):
            from another_s3_manager import config, s3_client

            self._asm_storage_fingerprint = s3_client.role_storage_fingerprint("Default", config.load_config())
            self.objects = {}
            self.uploads = []
            self.deleted = []
            self._paginator_pages = []

        def set_paginator_pages(self, pages):
            self._paginator_pages = pages

        def get_paginator(self, name):
            return FakePaginator(self._paginator_pages)

        def put_object(self, Bucket, Key, Body, ContentType=None):
            self.uploads.append({"Bucket": Bucket, "Key": Key, "Body": Body, "ContentType": ContentType})
            self.objects[Key] = Body

        def get_object(self, Bucket, Key):
            if Key not in self.objects:
                from botocore.exceptions import ClientError

                raise ClientError(
                    {"Error": {"Code": "NoSuchKey", "Message": "Key not found"}},
                    "GetObject",
                )
            return {
                "Body": BodyWrapper(self.objects[Key]),
                "ContentType": "application/octet-stream",
            }

        def delete_object(self, Bucket, Key):
            self.deleted.append({"Bucket": Bucket, "Key": Key})
            self.objects.pop(Key, None)

        def delete_objects(self, Bucket, Delete):
            for obj in Delete.get("Objects", []):
                key = obj.get("Key")
                self.deleted.append({"Bucket": Bucket, "Key": key})
                self.objects.pop(key, None)

    class BodyWrapper:
        def __init__(self, data: bytes):
            self._data = data

        def read(self):
            return self._data

    return FakeS3Client()


@pytest.fixture
def mock_boto3_client(mocker, fake_s3_client):
    """
    Mock boto3.client to return a fake S3 client.
    """
    return mocker.patch("boto3.client", return_value=fake_s3_client)


@pytest.fixture
def valid_user_dict():
    """Plain user dict suitable for stubbing load_users in auth tests."""
    from another_s3_manager import users
    from another_s3_manager.auth import hash_password

    return users.create_user("testuser", hash_password("testpass"), must_change_password=False)


@pytest.fixture
def valid_jwt_token(valid_user_dict):
    """Signed JWT for the valid_user_dict identity, with a CSRF claim."""
    from another_s3_manager import access

    return access.issue_session(access.Principal(valid_user_dict), method="pwd", lifetime_minutes=180)


@pytest.fixture
def db_session(monkeypatch, tmp_path, isolated_environment):
    """Use the guarded session database or a fresh SQLite database."""
    from another_s3_manager import database

    if _engine_url is not None and database.get_engine().url == _engine_url:
        with database.session_scope() as session:
            yield session
        return
    for name in DATABASE_AND_STORAGE_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))

    import importlib

    from another_s3_manager import constants

    importlib.reload(constants)
    importlib.reload(database)
    database.reset_engine_for_tests()

    from sqlalchemy import event

    from another_s3_manager.models import Base
    from tests import settings_store

    engine = database.get_engine()

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn, _):
        dbapi_conn.execute("PRAGMA foreign_keys = ON")

    Base.metadata.create_all(engine)
    settings_store.record_origin()

    # Yield a session bound to the same engine
    with database.session_scope() as session:
        yield session

    database.reset_engine_for_tests()


@pytest.fixture
def moto_s3():
    """In-memory S3 backend via moto. Yields a boto3 client bound to the mock backend
    so tests can pre-create buckets/objects. The mock_aws context manager intercepts
    boto3.client('s3', ...) calls globally, so s3_client._for_role helpers also hit
    the mock backend without extra wiring."""
    import boto3
    from moto import mock_aws

    # Force test credentials so boto3 doesn't try to read ~/.aws or env profiles
    os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
    os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
    os.environ.setdefault("AWS_SESSION_TOKEN", "testing")

    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        from another_s3_manager import config, s3_client

        client._asm_storage_fingerprint = s3_client.role_storage_fingerprint("Default", config.load_config())
        yield client


@pytest.fixture
def oidc(monkeypatch):
    import httpx

    from another_s3_manager import access, config
    from another_s3_manager.access.oidc import discovery
    from tests.oidc.fake_op import FakeOP
    from tests.settings_store import save_config

    monkeypatch.setenv("OIDC_ISSUER", "https://op.example")
    monkeypatch.setenv("PUBLIC_URL", "https://asm.example")
    monkeypatch.setenv("OIDC_CLIENT_ID", "asm")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setattr(discovery, "resolve_destination", lambda url, settings: frozenset({"93.184.216.34"}))
    op = FakeOP()
    cfg = config.load_config()
    cfg["auth"] = {
        "oidc": {"role_mapping": {"rules": [{"claim": "groups", "value": "data-team", "roles": ["Default"]}]}}
    }
    save_config(cfg)
    settings = access.oidc_settings(cfg)
    client = discovery.Discovery(settings, discovery.Outbound(settings, httpx.MockTransport(op.handle)))
    client.refresh()
    monkeypatch.setattr(discovery, "_discovery", client)
    return op
