"""The stored control record accepts exactly the format ASM writes."""

import json

import pytest

from another_s3_manager import control_record

VALID = {"format": 1, "mode": "uninitialized", "origin": "fresh", "source": None, "downgrade_target": None}
IMPORTED = {"kind": "legacy-file", "sha256": "0a" * 32, "retirement": "retired"}


def test_round_trip():
    for origin in control_record.ORIGINS:
        record = control_record.new(origin)
        assert control_record.parse(record.dump()) == record
    assert json.loads(control_record.new("fresh").dump()) == VALID
    for target in ("c180a001", "c131a001"):
        for mode, source in (
            ("managed", None),
            ("managed", {"kind": "package-file"}),
            ("database", {"kind": "legacy-file", "sha256": "0a" * 32, "retirement": "pending"}),
            ("database", {"kind": "package-file", "sha256": "0a" * 32, "retirement": "kept"}),
        ):
            record = control_record.ControlRecord(mode, "legacy-database", source, target)
            assert control_record.parse(record.dump()) == record


@pytest.mark.parametrize(
    "stored",
    [
        None,
        "",
        "[]",
        "{}",
        json.dumps(VALID) + " x",
        json.dumps(VALID)[:-1] + ', "mode": "managed"}',
        json.dumps({**VALID, "extra": 1}),
        json.dumps({**VALID, "format": 2}),
        json.dumps({**VALID, "format": True}),
        json.dumps({**VALID, "mode": "other"}),
        json.dumps({**VALID, "mode": []}),
        json.dumps({**VALID, "origin": None}),
        json.dumps({**VALID, "downgrade_target": "c200a001"}),
        json.dumps({**VALID, "downgrade_target": ["c180a001"]}),
        json.dumps({**VALID, "source": {}}),
        json.dumps({**VALID, "mode": "managed", "source": "text"}),
        json.dumps({**VALID, "mode": "managed", "source": {"size": float("nan")}}),
        json.dumps({**VALID, "mode": "managed", "source": {"path": "x" * 16384}}),
        json.dumps({**VALID, "mode": "managed"}).replace("null", "[" * 40 + "]" * 40, 1),
        "[" * 5000,
        json.dumps({**VALID, "source": {"kind": "package-file"}}),
        json.dumps({**VALID, "mode": "database", "source": {"kind": "package-file"}}),
        json.dumps({**VALID, "mode": "managed", "source": {"kind": "legacy-file"}}),
        json.dumps({**VALID, "mode": "managed", "source": IMPORTED}),
        json.dumps({**VALID, "mode": "database", "source": {**IMPORTED, "retirement": "lost"}}),
    ],
    ids=range(25),
)
def test_anything_else_is_refused_without_echoing_it(stored):
    with pytest.raises(control_record.ControlInvalid) as error:
        control_record.parse(stored)
    assert not stored or stored not in str(error.value)


def test_deep_source_is_refused():
    nested = '{"a":' * 40 + "1" + "}" * 40
    stored = json.dumps({**VALID, "mode": "managed"}).replace('"source": null', f'"source": {nested}')
    with pytest.raises(control_record.ControlInvalid):
        control_record.parse(stored)


def test_unknown_origin_is_never_written():
    with pytest.raises(control_record.ControlInvalid):
        control_record.new("guessed")


@pytest.mark.parametrize("ids", [[1], [0, 2], [0, 0]])
def test_unexpected_rows_are_refused(ids):
    with pytest.raises(control_record.ControlInvalid):
        control_record.read_state(lambda sql: [(i, control_record.new("fresh").dump()) for i in ids])
