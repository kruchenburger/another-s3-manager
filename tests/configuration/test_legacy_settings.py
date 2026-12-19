"""The settings of a file without a `schema_version` keep the value ASM 1.8.0 worked with."""

import json
import logging

import pytest

from another_s3_manager import config
from another_s3_manager.configuration import document, legacy_settings

WEEK = 604_800


def carried(**settings):
    """The settings that were carried over, and the notes about them."""
    parsed = document.parse_interchange(json.dumps({"roles": [], **settings}).encode())
    result = legacy_settings.carry_over(parsed, config)
    return {
        name: value for name, value in result.config.items() if name not in ("roles", "schema_version")
    }, result.notes


@pytest.mark.parametrize(
    ("name", "written", "effective"),
    [
        ("enable_lazy_loading", None, True),
        ("enable_lazy_loading", "false", True),
        ("enable_lazy_loading", 0, False),
        ("disable_deletion", None, False),
        ("disable_deletion", "false", True),
        ("max_file_size", "1000", 1000),
        ("max_file_size", 512, 512),
        ("max_file_size", None, 104_857_600),
        ("max_client_load", "500", 500),
        ("max_client_load", 300_000, 300_000),
        ("max_client_load", None, 10_000),
        ("move_max_objects", "7", 7),
        ("move_max_objects", None, 50_000),
        ("preview_text_extensions", [".TXT", 5, "md"], [".TXT", "md"]),
        ("preview_text_extensions", None, []),
        ("upload_inline_extensions", "pdf, png", ["pdf", "png"]),
        ("password_min_length", "12", 12),
        ("password_min_length", 60, 60),
        ("password_min_length", 8.5, 9),
        ("password_min_digits", -1, 0),
        ("mcp_enabled", None, False),
        ("mcp_enabled", "false", True),
        ("mcp_disable_writes", None, False),
        ("mcp_disable_writes", 1, True),
        ("mcp_text_extensions", "log", ["l", "o", "g"]),
        ("mcp_text_extensions", None, []),
        ("mcp_global_max_read_bytes", 1, 1),
        ("mcp_global_max_read_bytes", 99_999_999, 10_485_760),
        ("mcp_global_max_read_bytes", None, 10_485_760),
        ("mcp_summary_max_keys", 10, 1000),
        ("mcp_summary_max_keys", 2_000_000, 2_000_000),
        ("mcp_summary_prefix_scan_pages", "0", 1),
        ("mcp_list_page_size", 0, 1),
        ("mcp_list_page_size", 20_000, 20_000),
        ("mcp_list_max_page_size", None, 10_000),
    ],
)
def test_a_setting_keeps_the_value_that_1_8_worked_with(name, written, effective):
    settings, notes = carried(**{name: written})
    assert settings == {name: effective} and type(settings[name]) is type(effective)
    if document.same_json(written, effective):
        assert notes == ()
    else:
        assert notes == (f"{name} is {json.dumps(effective)}, as ASM 1.8 used it. The file has another value or none.",)


@pytest.mark.parametrize(
    ("default", "maximum", "effective"),
    [
        (7200, 3600, (3600, 3600)),
        ("many", "long", (3600, WEEK)),
        ("900", WEEK * 2, (900, WEEK)),
        (None, None, (3600, WEEK)),
        (1, 600, (60, 600)),
        (600, 1, (60, 60)),
    ],
)
def test_link_validity_is_what_1_8_granted(default, maximum, effective):
    settings, notes = carried(presigned_url_default_ttl=default, presigned_url_max_ttl=maximum)
    assert (settings["presigned_url_default_ttl"], settings["presigned_url_max_ttl"]) == effective
    assert len(notes) == (default != effective[0]) + (maximum != effective[1])


def test_a_written_maximum_also_limits_the_omitted_default():
    assert carried(presigned_url_max_ttl=600)[0] == {"presigned_url_default_ttl": 600, "presigned_url_max_ttl": 600}
    assert carried(presigned_url_max_ttl=7200)[0] == {"presigned_url_max_ttl": 7200}


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("move_max_objects", 0),
        ("move_max_objects", True),
        ("max_file_size", "secret-ish"),
        ("max_client_load", []),
        ("password_min_length", "secret-ish"),
        ("password_min_length", None),
        ("preview_text_extensions", 5),
        ("mcp_list_page_size", "secret-ish"),
    ],
)
def test_what_1_8_could_not_use_is_refused_by_name_without_its_value(name, value):
    with pytest.raises(document.DocumentError) as refused:
        carried(**{name: value})
    assert name in refused.value.reason and "secret-ish" not in str(refused.value)


def test_normal_settings_and_a_schema_2_file_are_not_touched(caplog):
    defaults = {name: value for name, value in config._get_default_config().items() if name != "roles"}
    with caplog.at_level(logging.WARNING):
        assert carried(**defaults) == (defaults, ())
        settings, notes = carried(schema_version=2, max_file_size="512")
    assert (settings["max_file_size"], notes, caplog.records) == ("512", (), [])
