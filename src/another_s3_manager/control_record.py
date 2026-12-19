"""The control row of `app_config` (id=0): how this schema came to be and what is in progress.

Pure format and state rules, shared by the schema commands and the database copy. The
origin is the only evidence that an installation existed before 2.0: it is written once,
while the schema is upgraded, and never recomputed.
"""

import json
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass

MODES = frozenset({"uninitialized", "database", "managed"})
FRESH = "fresh"
LEGACY_DATABASE = "legacy-database"
LEGACY_SQLITE_FILES = "legacy-sqlite-files"
ORIGINS = frozenset({FRESH, LEGACY_DATABASE, LEGACY_SQLITE_FILES})
# The revisions a stopped-server downgrade of app_config may aim at, newest first.
DOWNGRADE_TARGETS = ("c180a001", "c131a001")
# The file the first configuration came from: the one the deployment names, or the one inside the
# package, which 1.x reads when that one is missing.
CONFIGURED_FILE = "legacy-file"
PACKAGE_FILE = "package-file"
# What happened to the imported file: still to be renamed, renamed, left where it is because
# that failed (the next start tries again), or never to be touched because it was read-only.
RETIREMENTS = frozenset({"pending", "retired", "retained", "kept"})
_FORMAT = 1
_MAX_BYTES = 16 * 1024
_MAX_DEPTH = 32


class ControlInvalid(ValueError):
    """The stored rows are not a state any ASM version writes."""


@dataclass(frozen=True)
class ControlRecord:
    mode: str
    origin: str
    source: dict | None = None
    downgrade_target: str | None = None

    @property
    def from_package(self) -> bool:
        return self.source is not None and self.source["kind"] == PACKAGE_FILE

    @property
    def retirement_pending(self) -> bool:
        """The first start was interrupted between the import and the renaming of the file."""
        return self.mode == "database" and self.source is not None and self.source["retirement"] == "pending"

    def dump(self) -> str:
        return json.dumps({"format": _FORMAT, **asdict(self)}, separators=(",", ":"))


@dataclass(frozen=True)
class AppConfigState:
    """What `app_config` holds. `control` is None only while the table was just created."""

    control: ControlRecord | None
    document: bool

    @property
    def uninitialized(self) -> bool:
        """Only the schema's own bookkeeping: no mode is recorded and no configuration is stored."""
        return self.control is not None and self.control.mode == "uninitialized" and not self.document

    @property
    def downgrading(self) -> bool:
        return self.control is not None and self.control.downgrade_target is not None


def new(origin: str) -> ControlRecord:
    if origin not in ORIGINS:
        raise ControlInvalid("unknown origin")
    return ControlRecord("uninitialized", origin)


def _unique_keys(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ControlInvalid("duplicate key")
    return result


def _refuse_constant(name: str) -> None:
    raise ControlInvalid("non-finite number")


def _depth(value: object) -> int:
    children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return 1 + max(map(_depth, children), default=0) if isinstance(value, dict | list) else 0


def parse(text: object) -> ControlRecord:
    """Accept exactly the known format; never echo stored text in an error."""
    if not isinstance(text, str) or len(text.encode("utf-8", "surrogatepass")) > _MAX_BYTES:
        raise ControlInvalid("not a control record")
    try:
        value = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_refuse_constant)
        too_deep = _depth(value) > _MAX_DEPTH
    except (ValueError, RecursionError):
        raise ControlInvalid("not valid JSON") from None
    if too_deep:
        raise ControlInvalid("nested too deeply")
    if not isinstance(value, dict) or value.keys() != {"format", "mode", "origin", "source", "downgrade_target"}:
        raise ControlInvalid("unexpected fields")
    version = value.pop("format")
    if type(version) is not int or version != _FORMAT:
        raise ControlInvalid("unknown format")
    mode, origin, source, target = value["mode"], value["origin"], value["source"], value["downgrade_target"]
    if not isinstance(mode, str) or mode not in MODES or not isinstance(origin, str) or origin not in ORIGINS:
        raise ControlInvalid("unknown mode or origin")
    if target not in (None, *DOWNGRADE_TARGETS):
        raise ControlInvalid("unknown downgrade target")
    known = {"database": _is_import_record, "managed": _is_managed_record}
    if source is not None and (mode not in known or not known[mode](source)):
        raise ControlInvalid("unexpected source")
    return ControlRecord(**value)


def _is_import_record(source: object) -> bool:
    """The file the first configuration was imported from: its digest only, never its path."""
    return (
        isinstance(source, dict)
        and source.keys() == {"kind", "sha256", "retirement"}
        and source["kind"] in (CONFIGURED_FILE, PACKAGE_FILE)
        and isinstance(source["sha256"], str)
        and re.fullmatch("[0-9a-f]{64}", source["sha256"]) is not None
        and isinstance(source["retirement"], str)
        and source["retirement"] in RETIREMENTS
    )


def _is_managed_record(source: object) -> bool:
    """Only the file inside the package is remembered: every other managed file is the configured one."""
    return source == {"kind": PACKAGE_FILE}


def read_state(query: Callable[[str], list]) -> AppConfigState:
    """Read the whole table through `query` (a DBAPI cursor or a SQLAlchemy connection)."""
    rows = query("SELECT id, control FROM app_config ORDER BY id")
    if not rows:
        return AppConfigState(None, False)
    if [row[0] for row in rows] not in ([0], [0, 1]):
        raise ControlInvalid("unexpected rows")
    return AppConfigState(parse(rows[0][1]), len(rows) == 2)
