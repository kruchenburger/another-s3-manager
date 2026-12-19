"""The managed file: read as a whole, followed while it changes, and never written."""

import json
import logging
import os

import pytest

from another_s3_manager import access, config, configuration, database
from another_s3_manager.access import users
from another_s3_manager.configuration import document

ROLE = {"name": "Files", "type": "credentials", "access_key_id": "AKIA1", "secret_access_key": "s3cret"}


def write(settings, **version):
    config.CONFIG_FILE.write_text(json.dumps({**settings, **version}), encoding="utf-8")


def role(read=config.load_config, name="Files"):
    return next(role for role in read()["roles"] if role["name"] == name)


@pytest.mark.parametrize("read", [config.load_config, config.current_config], ids=["load", "current"])
@pytest.mark.parametrize(("version", "expected"), [({"schema_version": 2}, []), ({}, None)], ids=["schema-2", "1.x"])
def test_an_empty_bucket_list_means_what_its_schema_says(read, version, expected):
    write({"roles": [{**ROLE, "allowed_buckets": []}]}, **version)
    # The second read comes from what the first one published.
    assert [role(read)["allowed_buckets"], role(read)["allowed_buckets"]] == [expected, expected]
    assert access.allows_no_bucket(role(read)) is (expected == [])


def test_the_file_is_never_written():
    settings = {"roles": [{**ROLE, "allowed_buckets": []}]}
    write(settings)
    before = os.stat(config.CONFIG_FILE)
    assert config.load_config(force_reload=True)["password_min_length"] == 8  # a default, in memory only
    after = os.stat(config.CONFIG_FILE)
    assert json.loads(config.CONFIG_FILE.read_text()) == settings
    assert (before.st_mtime_ns, before.st_ino) == (after.st_mtime_ns, after.st_ino)


@pytest.mark.parametrize(
    "broken",
    [
        None,
        "{",
        '{"roles": [], "roles": []}',
        '{"schema_version": 3, "roles": []}',
        '{"schema_version": 2, "redacted": true, "roles": []}',
        '{"schema_version": 2, "roles": [], "max_file_size": 0}',
    ],
    ids=["missing", "syntax", "repeated-key", "version", "redacted", "setting"],
)
def test_an_unusable_file_withdraws_the_settings_until_it_is_corrected(broken):
    write({"roles": [ROLE]})
    seen = config.load_config()
    if broken is None:
        config.CONFIG_FILE.unlink()
    else:
        config.CONFIG_FILE.write_text(broken, encoding="utf-8")
    for read in (config.load_config, config.current_config, config.load_config):
        with pytest.raises(config.ConfigInvalid):
            read()
    # What was decided with the old settings must not commit any more.
    with database.session_scope() as session, pytest.raises(access.ConfigurationChanged):
        seen.recheck(session)
    write({"roles": [{**ROLE, "name": "Corrected"}]})
    assert role(name="Corrected")["access_key_id"] == "AKIA1"


@pytest.mark.parametrize(
    ("setting", "value"),
    [
        ("enable_lazy_loading", "yes"),
        ("max_file_size", "big"),
        ("move_max_objects", 0),
        ("max_client_load", 200_001),
        ("presigned_url_default_ttl", 1),
        ("presigned_url_max_ttl", 604_801),
        ("preview_text_extensions", "txt"),
        ("upload_inline_extensions", [1]),
        ("password_min_length", -1),
        ("mcp_enabled", "false"),
        ("mcp_disable_writes", 1),
        ("mcp_text_extensions", "log"),
        ("mcp_list_page_size", 0),
    ],
)
def test_a_setting_that_the_web_refuses_is_refused_in_a_schema_2_file_by_name(setting, value):
    write({"roles": [ROLE], setting: value}, schema_version=2)
    with pytest.raises(config.ConfigInvalid, match=setting):
        config.load_config()


def test_a_setting_is_normalized_like_a_save_and_an_omitted_one_keeps_its_default(monkeypatch):
    monkeypatch.setenv("MAX_CLIENT_LOAD", "777")
    settings = {"password_min_length": "12", "presigned_url_max_ttl": "600", "preview_text_extensions": [".TXT", " "]}
    write({"roles": [ROLE], **settings}, schema_version=2)
    seen = config.load_config()
    assert {key: seen[key] for key in settings} == {
        "password_min_length": 12,
        "presigned_url_max_ttl": 600,
        "preview_text_extensions": ["txt"],
    }
    # The default lifetime is longer than this maximum; only a pair that the file gives is compared.
    assert (seen["presigned_url_default_ttl"], config.resolve_presigned_ttls(seen)) == (3600, (600, 600))
    assert (seen["max_client_load"], seen["mcp_list_page_size"], seen["password_min_digits"]) == (777, 1000, 1)


def test_a_1x_file_keeps_the_values_1_8_worked_with_and_says_so_once(caplog):
    """At the start and after every change of the file."""
    written = {"max_file_size": 512, "max_client_load": "300000", "mcp_list_page_size": None}
    write({"roles": [ROLE], **written, "presigned_url_default_ttl": 7200, "presigned_url_max_ttl": 600})

    def notes():
        return [r.getMessage() for r in caplog.records if "ASM 1.8" in r.getMessage()]

    with caplog.at_level(logging.WARNING):
        for _ in range(2):
            seen = config.load_config()
            assert (seen["max_file_size"], seen["max_client_load"], seen["mcp_list_page_size"]) == (512, 300_000, 1000)
            assert config.resolve_presigned_ttls(seen) == (600, 600)
            assert len(notes()) == 3  # 512 is used as written
        assert (
            "Managed configuration: max_client_load is 300000, as ASM 1.8 used it. The file has another value or none."
            in notes()
        )
        write({"roles": [ROLE], "max_file_size": "100"})
        assert config.load_config(force_reload=True)["max_file_size"] == 100
        assert notes()[3:] == [
            "Managed configuration: max_file_size is 100, as ASM 1.8 used it. The file has another value or none."
        ]
    write({"roles": [ROLE], "move_max_objects": 0})
    with pytest.raises(config.ConfigInvalid, match="move_max_objects"):
        config.load_config(force_reload=True)


def test_a_missing_file_never_becomes_defaults():
    config.CONFIG_FILE.unlink()
    with pytest.raises(config.ConfigInvalid):
        config.load_config()
    assert not config.CONFIG_FILE.exists()


def test_settings_may_not_use_the_last_nesting_level():
    def nested(levels):
        value = "leaf"
        for _ in range(levels):
            value = [value]
        return value

    # The document and "roles" and the role are three levels already.
    for levels, usable in ((document.MAX_NESTING - 4, True), (document.MAX_NESTING - 3, False)):
        write({"roles": [{**ROLE, "note": nested(levels)}]}, schema_version=2)
        if usable:
            assert role()["note"] == nested(levels)
        else:
            with pytest.raises(config.ConfigInvalid, match="nest"):
                config.load_config(force_reload=True)


def _project(root, name, settings):
    """One generation of a projected ConfigMap volume."""
    directory = root / name
    directory.mkdir()
    (directory / "config.json").write_text(json.dumps(settings), encoding="utf-8")
    return directory


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX symlinks")
def test_a_replaced_configmap_is_followed(tmp_path, monkeypatch):
    root = tmp_path / "mount"
    root.mkdir()
    first = _project(root, "..2026_1", {"roles": [ROLE]})
    (root / "..data").symlink_to(first.name)
    (root / "config.json").symlink_to("..data/config.json")
    monkeypatch.setattr(config, "CONFIG_FILE", root / "config.json")
    assert [r["name"] for r in config.load_config()["roles"]] == ["Files"]
    # The same length and the same times: only the link tells that the content is another one.
    second = _project(root, "..2026_2", {"roles": [{**ROLE, "name": "Other"}]})
    stat = os.stat(first / "config.json")
    os.utime(second / "config.json", ns=(stat.st_atime_ns, stat.st_mtime_ns))
    (root / "..data_tmp").symlink_to(second.name)
    os.replace(root / "..data_tmp", root / "..data")
    assert [r["name"] for r in config.load_config()["roles"]] == ["Other"]


def test_an_edit_keeps_the_grants_and_a_returning_name_revives_them():
    write({"roles": [ROLE, {**ROLE, "name": "Other"}]})
    user = users.create_user("ann", "x", allowed_roles=["Files"])
    write({"roles": [{**ROLE, "name": "Other"}]})
    assert access.allowed_roles(user, config.load_config()) == []
    write({"roles": [ROLE]})
    assert access.allowed_roles(users.get_user_by_username("ann"), config.load_config()) == ["Files"]


def test_references_are_resolved_in_memory_only(monkeypatch):
    monkeypatch.setenv("FILES_SECRET", "from-the-environment")
    write({"roles": [{**ROLE, "secret_access_key": "${FILES_SECRET}", "access_key_id": "${FILES_ID}"}]})
    with pytest.raises(config.ConfigInvalid, match="FILES_ID"):
        config.load_config()
    monkeypatch.setenv("FILES_ID", "AKIA-ENV")
    loaded = role()
    assert (loaded["access_key_id"], loaded["secret_access_key"]) == ("AKIA-ENV", "from-the-environment")
    exported = config.redacted_export()
    assert "from-the-environment" not in exported and "FILES_SECRET" not in exported
    assert json.loads(exported)["roles"][0]["access_key_id"] == "${FILES_ID}"
    assert "from-the-environment" not in config.CONFIG_FILE.read_text()


@pytest.mark.parametrize(
    "fields",
    [{"endpoint_url": "${HOST}"}, {"description": "${FILES_SECRET}"}],
    ids=["another-field", "text"],
)
def test_references_elsewhere_are_refused(monkeypatch, fields):
    monkeypatch.setenv("FILES_SECRET", "x")
    monkeypatch.setenv("HOST", "https://s3.example.com")
    write({"roles": [{**ROLE, **fields}]})
    with pytest.raises(config.ConfigInvalid):
        config.load_config()


def test_the_web_never_saves_over_the_file():
    with pytest.raises(config.DocumentError) as refused:
        config.publish_web_update({"roles": []}, actor={"id": 1}, expected_generation=None)
    assert refused.value.code == "CONFIG_MANAGED"


def test_nothing_secret_is_in_the_representation_of_a_loaded_file():
    write({"roles": [ROLE]})
    config.load_config()
    assert "s3cret" not in repr(config._managed)
    assert isinstance(config._managed, configuration.ManagedFile)


def test_a_file_replaced_while_it_is_read_is_read_again(monkeypatch):
    write({"roles": [ROLE]})
    original = os.fstat
    replaced = []

    def fstat(descriptor):
        status = original(descriptor)
        if not replaced:
            replaced.append(None)
            write({"roles": [{**ROLE, "name": "Replacement"}]})
        return status

    monkeypatch.setattr(os, "fstat", fstat)
    assert [r["name"] for r in config.load_config()["roles"]] == ["Replacement"]
