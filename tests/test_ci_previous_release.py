"""The CI rollback base resolver picks the previous published release."""

import importlib.util
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "previous_release", Path(__file__).resolve().parents[1] / "scripts" / "ci" / "previous_release.py"
)
resolver = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(resolver)

TAGS = ["v1.4.2", "v1.5.0", "v1.6.0", "v1.10.0-rc1"]
RELEASES = ["v1.4.2", "v1.5.0", "v1.6.0"]


@pytest.mark.parametrize(
    "case,tags,releases,below,override,expected",
    [
        ("pr after v1.6.0", TAGS, RELEASES, None, None, "1.6.0"),
        ("numeric, not lexical", ["v1.9.0", "v1.10.0"], ["v1.9.0", "v1.10.0"], None, None, "1.10.0"),
        ("below excludes the release itself", TAGS, RELEASES, "1.6.0", None, "1.5.0"),
        ("below accepts a v prefix", TAGS, RELEASES, "v1.6.0", None, "1.5.0"),
        ("below above everything", TAGS, RELEASES, "1.7.0", None, "1.6.0"),
        ("below the oldest", TAGS, RELEASES, "1.4.2", None, None),
        ("prerelease tag never qualifies", ["v1.6.0", "v1.7.0-rc1"], ["v1.6.0", "v1.7.0-rc1"], None, None, "1.6.0"),
        ("prerelease release is filtered out by the caller", ["v1.6.0", "v1.7.0"], ["v1.6.0"], None, None, "1.6.0"),
        ("tag without a published release", ["v1.6.0", "v1.7.0"], ["v1.6.0"], None, None, "1.6.0"),
        ("release without a fetched tag", ["v1.6.0"], ["v1.6.0", "v1.7.0"], None, None, "1.6.0"),
        (
            "non-semver tags",
            ["latest", "1.6.0", "v1.6", "v1.6.0.1", "v01.6.0x", "release-1", "v١.٢.٣", "v1.5.0"],
            ["latest", "1.6.0", "v1.6", "v1.6.0.1", "v01.6.0x", "release-1", "v١.٢.٣", "v1.5.0"],
            None,
            None,
            "1.5.0",
        ),
        ("no tags", [], RELEASES, None, None, None),
        ("no releases", TAGS, [], None, None, None),
        ("override wins", TAGS, RELEASES, None, "v1.4.2", "1.4.2"),
        ("override wins over below", TAGS, RELEASES, "1.5.0", "v1.6.0", "1.6.0"),
        ("override needs no release", [], [], None, "v1.3.0", "1.3.0"),
        ("whitespace around names", [" v1.6.0 \r"], ["v1.6.0\r"], None, None, "1.6.0"),
    ],
)
def test_resolve(case, tags, releases, below, override, expected):
    assert resolver.resolve(tags, releases, below=below, override=override) == expected, case


@pytest.mark.parametrize("override", ["1.6.0", "v1.6", "v1.6.0-rc1", "latest"])
def test_malformed_override_is_refused(override):
    with pytest.raises(ValueError, match="ROLLBACK_BASE"):
        resolver.resolve(TAGS, RELEASES, override=override)


def test_malformed_below_is_refused():
    with pytest.raises(ValueError, match="--below"):
        resolver.resolve(TAGS, RELEASES, below="1.6")


def _files(tmp_path, tags, releases):
    tags_file = tmp_path / "tags.txt"
    releases_file = tmp_path / "releases.txt"
    tags_file.write_text("\n".join(tags) + "\n", encoding="utf-8")
    releases_file.write_text("\n".join(releases) + "\n", encoding="utf-8")
    return ["--tags-file", str(tags_file), "--releases-file", str(releases_file)]


def test_cli_prints_version_without_v(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ROLLBACK_BASE", raising=False)
    assert resolver.main(_files(tmp_path, TAGS, RELEASES)) == 0
    assert capsys.readouterr().out == "1.6.0\n"


def test_cli_prints_none_without_candidates(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ROLLBACK_BASE", raising=False)
    assert resolver.main(_files(tmp_path, ["v1.0.0-rc1"], [])) == 0
    captured = capsys.readouterr()
    assert captured.out == "none\n"
    assert "no published release" in captured.err


def test_cli_logs_the_environment_override(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ROLLBACK_BASE", "v1.5.0")
    assert resolver.main(_files(tmp_path, TAGS, RELEASES)) == 0
    captured = capsys.readouterr()
    assert captured.out == "1.5.0\n"
    assert "ROLLBACK_BASE=v1.5.0 overrides" in captured.err


def test_cli_empty_environment_override_is_ignored(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ROLLBACK_BASE", "  ")
    assert resolver.main(_files(tmp_path, TAGS, RELEASES)) == 0
    assert capsys.readouterr().out == "1.6.0\n"


def test_cli_rejects_a_malformed_override(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ROLLBACK_BASE", raising=False)
    assert resolver.main([*_files(tmp_path, TAGS, RELEASES), "--override", "1.5.0"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "ROLLBACK_BASE must look like vX.Y.Z" in captured.err


ROOT = Path(__file__).resolve().parents[1]
TRANSFORM = ROOT / "scripts" / "ci" / "rollback_config_transform.py"


def test_rollback_transform_drops_what_1_6_refuses(tmp_path, monkeypatch):
    import json
    import runpy
    import sys

    path = tmp_path / "config.json"
    rules = [
        {"claim": "groups", "value": "guests", "admit": True},
        {"claim": "groups", "value": "readers", "roles": ["reader"], "admit": True},
        {"claim": "groups", "value": "admins", "admin": True, "admit": True},
        {"claim": "groups", "value": "plain", "roles": ["reader"]},
        {"claim": "groups", "value": "off", "roles": ["reader"], "admit": False},
    ]
    original = {
        "roles": [{"name": "reader"}],
        "auth": {"oidc": {"email_linking": False, "role_mapping": {"rules": rules}}},
    }
    path.write_text(json.dumps(original), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [str(TRANSFORM), str(path)])
    runpy.run_path(str(TRANSFORM), run_name="__main__")
    result = json.loads(path.read_text(encoding="utf-8"))
    assert result == {
        "roles": [{"name": "reader"}],
        "auth": {
            "oidc": {
                "role_mapping": {
                    "rules": [
                        {"claim": "groups", "value": "readers", "roles": ["reader"]},
                        {"claim": "groups", "value": "admins", "admin": True},
                        {"claim": "groups", "value": "plain", "roles": ["reader"]},
                        {"claim": "groups", "value": "off", "roles": ["reader"]},
                    ]
                }
            }
        },
    }
    assert not (tmp_path / "config.json.tmp").exists()


def test_rollback_transform_leaves_a_config_without_sso_alone(tmp_path, monkeypatch):
    import json
    import runpy
    import sys

    path = tmp_path / "config.json"
    path.write_text(json.dumps({"roles": []}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [str(TRANSFORM), str(path)])
    runpy.run_path(str(TRANSFORM), run_name="__main__")
    assert json.loads(path.read_text(encoding="utf-8")) == {"roles": []}


def test_docs_show_the_exact_transform_ci_runs():
    guide = (ROOT / "docs" / "sso.md").read_text(encoding="utf-8")
    assert TRANSFORM.read_text(encoding="utf-8").strip() in guide
