"""What ASM 1.8.0 did with the settings of a file without a `schema_version`.

Such a file worked, so an upgrade must neither refuse nor reinterpret it: every setting is carried
over with the value 1.8.0 worked with, also one that a save would refuse today. Only a value that
1.8.0 itself failed on is refused, by name. A schema-2 file has the strict rules of a save instead
(`document.normalize_file_settings`).
"""

import json
import math
import re
from collections.abc import Callable
from dataclasses import replace
from typing import Any, Protocol

from another_s3_manager import storage
from another_s3_manager.configuration import document


class LegacyEnvironment(document.UpdateEnvironment, Protocol):
    """The resolvers 1.8.0 already had, looked up on their owner (the `config` module)."""

    def _get_default_config(self) -> dict[str, Any]: ...
    def resolve_presigned_ttls(self, config: dict, /, *, report: bool) -> tuple[int, int]: ...


def carry_over(parsed: document.Interchange, env: LegacyEnvironment) -> document.Interchange:
    """The file with the settings 1.8.0 worked with; `notes` name the ones that are written differently.

    Raises DocumentError naming a setting that 1.8.0 could not work with. A schema-2 file is returned as it is.
    """
    if not parsed.legacy:
        return parsed
    written = parsed.config
    config, notes = dict(written), list(parsed.notes)
    for name, value in _effective(written, env).items():
        if name not in written or not document.same_json(value, written[name]):
            config[name] = value
            notes.append(f"{name} is {json.dumps(value)}, as ASM 1.8 used it. The file has another value or none.")
    return replace(parsed, config=config, notes=tuple(notes))


def carry_over_if_usable(parsed: document.Interchange, env: LegacyEnvironment) -> document.Interchange:
    """For showing a file that may be broken: then as it is written."""
    try:
        return carry_over(parsed, env)
    except document.DocumentError:
        return parsed


def _effective(written: dict, env: LegacyEnvironment) -> dict[str, Any]:
    """The value 1.8.0 worked with, for every setting that the file gives or that another one limits."""
    defaults = env._get_default_config()
    read_ceiling = defaults["mcp_global_max_read_bytes"]

    def number(least: int, default: int) -> Callable[[Any], int]:
        # With `null` only the MCP tool that needs it failed. The default is better than no upgrade.
        return lambda value: default if value is None else max(least, int(value))

    rules: dict[str, Callable[[Any], Any]] = {
        "enable_lazy_loading": lambda value: env.default_lazy_loading() if value is None else bool(value),
        "disable_deletion": bool,
        "mcp_enabled": bool,
        "mcp_disable_writes": bool,
        "max_file_size": lambda value: env.resolve_max_file_size({"max_file_size": value}),
        "max_client_load": lambda value: env.resolve_max_client_load({"max_client_load": value}, env_fallback=False),
        "move_max_objects": lambda value: env.resolve_move_max_objects({"move_max_objects": value}),
        "preview_text_extensions": _extensions,
        "upload_inline_extensions": _extensions,
        # It became a set, so a text stood for its single characters.
        "mcp_text_extensions": lambda value: _extensions(list(value) if isinstance(value, str) else value),
        "mcp_global_max_read_bytes": lambda value: read_ceiling if value is None else min(int(value), read_ceiling),
        "mcp_summary_max_keys": number(1000, defaults["mcp_summary_max_keys"]),
        "mcp_summary_prefix_scan_pages": number(1, defaults["mcp_summary_prefix_scan_pages"]),
        "mcp_list_page_size": number(1, defaults["mcp_list_page_size"]),
        "mcp_list_max_page_size": number(1, defaults["mcp_list_max_page_size"]),
        **{name: _requirement for name in defaults if name.startswith("password_min_")},
    }
    result = {}
    for name in sorted(rules.keys() & written.keys()):
        try:
            result[name] = rules[name](written[name])
        except (ValueError, TypeError):
            raise document.DocumentError("CONFIG_INVALID", f"{name} has a value that ASM 1.8 could not use") from None
    return result | _link_validity(written, defaults, env)


def _extensions(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        # 1.8.0 looked for the extension inside the text.
        return re.findall("[a-z0-9]+", value)
    if not isinstance(value, list):
        raise TypeError
    return [item for item in value if isinstance(item, str)]  # nothing else was ever equal to an extension


def _requirement(value: Any) -> int:
    """A password needs this many: a fraction counted as the next whole number, a negative one as none."""
    return max(0, math.ceil(value) if isinstance(value, float) else int(value))


def _link_validity(written: dict, defaults: dict, env: LegacyEnvironment) -> dict[str, int]:
    """Both lifetimes as they were granted: never above the maximum, never below the shortest link.

    One the file leaves out is given only where the written one changes its default.
    """
    names = ("presigned_url_default_ttl", "presigned_url_max_ttl")
    default, maximum = env.resolve_presigned_ttls(written, report=False)
    maximum = max(maximum, storage.PRESIGNED_URL_MIN_TTL)
    values = (storage.clamp_presigned_ttl(default, maximum), maximum)
    if not written.keys() & set(names):
        return {}
    return {name: value for name, value in zip(names, values) if name in written or value != defaults[name]}
