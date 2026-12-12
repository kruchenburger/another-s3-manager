"""Base-path resolution (ASM-86, config.resolve_base_path): BASE_PATH and the s3manager ROOT_URL alias."""

import pytest

from another_s3_manager import config

# Any s3manager-specific variable activates compatibility (1.3.5 activation rule).
COMPAT = {"ACCESS_KEY_ID": "AK", "SECRET_ACCESS_KEY": "SK-value"}


def set_env(monkeypatch, values):
    for key, value in values.items():
        monkeypatch.setenv(key, value)


def test_root_when_nothing_is_set():
    assert config.resolve_base_path() == ("", None)


@pytest.mark.parametrize("raw", ["/", "  ", ""])
def test_root_values_of_base_path(monkeypatch, raw):
    monkeypatch.setenv("BASE_PATH", raw)
    assert config.resolve_base_path() == ("", None)


def test_base_path_is_always_read(monkeypatch):
    monkeypatch.setenv("BASE_PATH", "teamx/")
    assert config.resolve_base_path() == ("/teamx", "BASE_PATH")


def test_root_url_is_read_while_compat_is_active(monkeypatch):
    set_env(monkeypatch, {**COMPAT, "ROOT_URL": "teamx"})
    assert config.resolve_base_path() == ("/teamx", "ROOT_URL")


def test_root_url_is_ignored_without_compat(monkeypatch):
    # ROOT_URL is a generic name (Gitea and others use it for a full URL).
    monkeypatch.setenv("ROOT_URL", "https://git.example/")
    assert config.resolve_base_path() == ("", None)


def test_root_url_is_ignored_when_compat_is_off(monkeypatch):
    set_env(monkeypatch, {**COMPAT, "S3MANAGER_COMPAT": "off", "ROOT_URL": "teamx"})
    assert config.resolve_base_path() == ("", None)


def test_equal_values_are_accepted(monkeypatch):
    set_env(monkeypatch, {**COMPAT, "ROOT_URL": "teamx", "BASE_PATH": "/teamx/"})
    assert config.resolve_base_path() == ("/teamx", "BASE_PATH")


def test_different_values_are_refused_naming_both(monkeypatch):
    set_env(monkeypatch, {**COMPAT, "ROOT_URL": "teamx", "BASE_PATH": "/teamy"})
    with pytest.raises(ValueError) as caught:
        config.resolve_base_path()
    assert str(caught.value) == "BASE_PATH (/teamy) and ROOT_URL (/teamx) disagree; set only one of them"


def test_root_base_path_and_a_root_url_disagree(monkeypatch):
    set_env(monkeypatch, {**COMPAT, "ROOT_URL": "teamx", "BASE_PATH": "/"})
    with pytest.raises(ValueError, match=r"BASE_PATH \(/\) and ROOT_URL \(/teamx\) disagree"):
        config.resolve_base_path()


@pytest.mark.parametrize(("name", "env"), [("BASE_PATH", {}), ("ROOT_URL", COMPAT)])
def test_invalid_value_names_the_variable(monkeypatch, name, env):
    set_env(monkeypatch, {**env, name: "/api"})
    with pytest.raises(ValueError) as caught:
        config.resolve_base_path()
    assert str(caught.value) == f"{name}: must not start with /api: ASM serves that path itself"
