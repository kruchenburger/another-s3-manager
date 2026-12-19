"""The control row of `app_config` (id=0): how this schema came to be and what is in progress.

Pure format and state rules, shared by the schema commands and the database copy. The
origin is the only evidence that an installation existed before 2.0: it is written once,
while the schema is upgraded, and never recomputed.
"""

import json
from collections.abc import Callable
from dataclasses import asdict, dataclass

MODES = frozenset({"uninitialized", "database", "managed"})
FRESH = "fresh"
LEGACY_DATABASE = "legacy-database"
LEGACY_SQLITE_FILES = "legacy-sqlite-files"
ORIGINS = frozenset({FRESH, LEGACY_DATABASE, LEGACY_SQLITE_FILES})
# The revisions a stopped-server downgrade of app_config may aim at, newest first.
DOWNGRADE_TARGETS = ("c180a001", "c131a001")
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

    def dump(self) -> str:
        return json.dumps({"format": _FORMAT, **asdict(self)}, separators=(",", ":"))


@dataclass(frozen=True)
class AppConfigState:
    """What `app_config` holds. `control` is None only while the table was just created."""

    control: ControlRecord | None
    document: bool

    @property
    def dormant(self) -> bool:
        """Only the schema's own bookkeeping: no mode was chosen and no configuration is stored."""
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
    if source is not None and (mode == "uninitialized" or not isinstance(source, dict)):
        raise ControlInvalid("unexpected source")
    return ControlRecord(**value)


def read_state(query: Callable[[str], list]) -> AppConfigState:
    """Read the whole table through `query` (a DBAPI cursor or a SQLAlchemy connection)."""
    rows = query("SELECT id, control FROM app_config ORDER BY id")
    if not rows:
        return AppConfigState(None, False)
    if [row[0] for row in rows] not in ([0], [0, 1]):
        raise ControlInvalid("unexpected rows")
    return AppConfigState(parse(rows[0][1]), len(rows) == 2)
