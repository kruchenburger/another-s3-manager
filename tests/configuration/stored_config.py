"""Both configuration authorities for tests, without the import of a first start (not a test module)."""

import json
import os
import sys
from contextlib import contextmanager
from copy import deepcopy

from sqlalchemy import delete, select

from another_s3_manager import config, configuration, constants, control_record
from another_s3_manager.access import users
from another_s3_manager.configuration import document
from another_s3_manager.database import get_engine, session_scope
from another_s3_manager.models import AppConfig

DATABASE_MODE = control_record.ControlRecord("database", control_record.FRESH).dump()


def write_rows(stored, *, generation=1, control=DATABASE_MODE, document_generation=None):
    """Both rows as another process would commit them: without any lock of this one."""
    text = stored if isinstance(stored, str) or stored is None else document.dump_stored(stored)
    with session_scope() as session:
        session.execute(delete(AppConfig))
        session.add(AppConfig(id=0, generation=generation, control=control, updated_by="schema"))
        if text is not None:
            session.add(
                AppConfig(
                    id=1,
                    generation=document_generation or generation,
                    schema_version=document.SCHEMA_VERSION,
                    document=text,
                    updated_by="bootstrap",
                )
            )


def rows():
    """(generation, updated_by) of the control and the document row, and the stored text."""
    with session_scope() as session:
        control, stored = session.scalars(select(AppConfig).order_by(AppConfig.id)).all()
        return (control.generation, control.updated_by), (stored.generation, stored.updated_by), stored.document


class DatabaseStore:
    """The database is the authority. `change` publishes from outside, as a console process does."""

    def __init__(self, monkeypatch, settings):
        get_engine()  # finding the database file may read the configuration
        self.monkeypatch = monkeypatch
        self.settings = deepcopy(settings)
        self.generation = 1
        self.clears = []
        write_rows(document.StoredDocument(self.settings))
        self.restart()

    def restart(self):
        """What a restarted process has: no snapshot, and the key source selected again."""
        self.authority = configuration.DatabaseConfiguration(
            config,
            configuration.select_key_source(os.environ, constants.get_data_dir()),
            lambda: self.clears.append(None),
        )
        self.monkeypatch.setattr(config, "_database_configuration", self.authority)

    def change(self, **settings):
        self.settings = {**self.settings, **deepcopy(settings)}
        self.generation += 1
        write_rows(document.StoredDocument(self.settings), generation=self.generation)


class FileStore:
    """The managed file is the authority. `change` only edits it, as its operator does: ASM isn't told."""

    def __init__(self, _monkeypatch, settings):
        self.settings = deepcopy(settings)
        self._edit()
        config.load_config(force_reload=True)

    def _edit(self):
        path = config.CONFIG_FILE
        # Edits within one tick of the file system clock would look like one; nobody edits that fast.
        later = path.stat().st_mtime_ns + 1_000_000_000 if path.exists() else None
        path.write_text(json.dumps(self.settings), encoding="utf-8")
        if later is not None:
            os.utime(path, ns=(later, later))

    def change(self, **settings):
        self.settings = {**self.settings, **deepcopy(settings)}
        self._edit()


def before_write(monkeypatch, action, *, every=False):
    """Run `action` after the decision and just before the write that depends on it begins.

    That is the window a publication can win. No sleeps and no threads: the publication is
    complete when the write begins. Account lookups open a writer transaction too and don't
    count: they come before the decision. Returns the list of transactions started since.
    """
    original = users.write_scope
    started = []

    def scope(decided_on=None):
        caller = sys._getframe(1).f_code.co_name
        return original() if caller in ("get_user_by_username", "get_user_by_id") else deciding(decided_on)

    @contextmanager
    def deciding(decided_on):
        started.append(None)
        if every or len(started) == 1:
            action()
        with original(decided_on) as session:
            yield session

    monkeypatch.setattr(users, "write_scope", scope)
    return started
