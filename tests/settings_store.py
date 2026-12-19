"""Settings for tests (not a test module): how they get into the current authority, and how to read them back.

Every test starts as an installation that was upgraded with a managed file (`isolated_environment`),
so `save_config` edits that file. `import_settings` runs the real first start of database mode.
"""

import json
from copy import deepcopy

from another_s3_manager import config, control_record, s3_client
from another_s3_manager.configuration import document, protection, service
from another_s3_manager.database import get_engine, session_scope
from another_s3_manager.schema import insert_control

VERSION_FIELDS = {"schema_version", "generation", "configuration"}
ROLE_MARKERS = {"available", "unavailable_code", "unavailable_reason", "sse_approved"}


def record_origin(origin=control_record.LEGACY_DATABASE):
    """The control row of a schema that the models created; the real upgrade writes one too."""
    with get_engine().begin() as connection:
        insert_control(connection, origin)


def import_settings(monkeypatch):
    """Database mode, through the import that the first start runs."""
    monkeypatch.setenv("ASM_CONFIG_MODE", "database")
    config.activate(s3_client.clear_s3_clients_cache)
    config.retire_imported_source()


def save_config(settings):
    """The operator replaces the settings. Environment roles belong to the environment, not to them."""
    names = config.env_role_names()
    roles = [role for role in settings.get("roles", []) if role.get("name") not in names]
    settings = deepcopy({**settings, "roles": roles})
    if config._database_configuration is None:
        config.CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        config.CONFIG_FILE.write_text(json.dumps(settings), encoding="utf-8")
    else:
        _replace_stored(settings)
    config.load_config(force_reload=True)


def _replace_stored(settings):
    """As another process would: a new generation, without the pruning of a web save."""
    source = config.configuration_key_source()
    with session_scope() as session:
        stored = service._read_stored(session)
        ring = protection.read_key_ring(source)
        if ring is None and protection.needs_key(settings, stored.document):
            ring = protection.create_default_key(source)
        replacement = protection.protect_update(settings, stored.document, ring)
        service._write(session, stored.generation, stored.generation + 1, replacement, "console")


def own_settings():
    """The settings of the authority itself, without the environment roles, secrets opened."""
    names = config.env_role_names()
    settings = deepcopy(dict(config.load_config(force_reload=True)))
    return {**settings, "roles": [role for role in settings["roles"] if role.get("name") not in names]}


def merge_update(new, old):
    """`document.merge_update` with the environment of this process."""
    return document.merge_update(new, old, config)


def prepare_update(new, old, *, compatible=True):
    """`document.prepare_update` with the environment of this process."""
    return document.prepare_update(new, old, config, compatible=compatible)


def sent_back(body):
    """What the settings page sends for an unchanged page: no computed field and no marker."""
    computed = VERSION_FIELDS | {"auth_runtime", "current_role", "data_dir", "is_read_only"}
    roles = [
        {k: v for k, v in role.items() if k not in ROLE_MARKERS | {"sse_kms_key_id_set"}} for role in body["roles"]
    ]
    return {**{key: value for key, value in body.items() if key not in computed}, "schema_version": 2, "roles": roles}
