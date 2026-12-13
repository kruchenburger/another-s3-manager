"""Run the schema upgrade before application startup."""

from pathlib import Path

from alembic import command
from alembic.config import Config

from another_s3_manager import database


class DatabaseStartupError(RuntimeError):
    """Safe diagnostic for the startup adapter."""


def check_startup_database() -> None:
    """Reject unsupported targets before Access initializes its engine."""
    try:
        database.get_engine(for_startup=True)
    except database.DatabaseError as error:
        raise DatabaseStartupError(str(error)) from None


def ensure_schema() -> None:
    """Run `alembic upgrade head` programmatically.

    Looks for alembic.ini and migrations/ in the current working directory.
    Local dev: run from repo root, both are present.
    Docker: WORKDIR /app, Dockerfile copies migrations/ + alembic.ini to /app.
    """
    cwd = Path.cwd()
    alembic_cfg_path = cwd / "alembic.ini"
    if not alembic_cfg_path.exists():
        # Fallback for environments where cwd isn't repo root: try resolving from __file__
        repo_root = Path(__file__).resolve().parent.parent.parent
        alembic_cfg_path = repo_root / "alembic.ini"
        cwd = repo_root
    cfg = Config(str(alembic_cfg_path))
    # Cache the real [alembic] section (including prepend_sys_path) before
    # clearing config_file_name. Otherwise Alembic caches an empty parser.
    _ = cfg.file_config
    cfg.set_main_option("script_location", str(cwd / "migrations"))
    # Skip env.py's fileConfig at startup. Its default disable_existing_loggers
    # would silence the application and uvicorn and replace the root handlers.
    cfg.config_file_name = None
    try:
        connection = database.migration_connection()
    except database.DatabaseError as error:
        raise DatabaseStartupError(str(error)) from None
    with connection:
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "head")
