"""Config resolves every limit value once (config -> env -> default)."""

import pytest

from another_s3_manager import config


def test_config_max_client_load_config_env_default(monkeypatch):
    monkeypatch.setenv("MAX_CLIENT_LOAD", "777")
    assert config.resolve_max_client_load({"max_client_load": "123"}) == 123
    assert config.resolve_max_client_load({}) == 777
    monkeypatch.delenv("MAX_CLIENT_LOAD")
    assert config.resolve_max_client_load({}) == 10000


def test_config_max_client_load_without_env_fallback(monkeypatch):
    monkeypatch.setenv("MAX_CLIENT_LOAD", "777")
    assert config.resolve_max_client_load({}, env_fallback=False) == 10000
    assert config.resolve_max_client_load({"max_client_load": 55}, env_fallback=False) == 55


def test_config_presigned_max_ttl_unclamped_raw_value(monkeypatch):
    monkeypatch.setenv("PRESIGNED_URL_MAX_TTL", "100")
    # No env fallback and no 7-day ceiling clamp (spec D5).
    assert config.presigned_max_ttl_unclamped({}) == 604800
    assert config.presigned_max_ttl_unclamped({"presigned_url_max_ttl": 9_999_999}) == 9_999_999
    with pytest.raises(ValueError):
        config.presigned_max_ttl_unclamped({"presigned_url_max_ttl": "garbage"})


def test_config_global_read_cap_default_is_access_ceiling():
    assert config.resolve_global_read_cap({}) == 10_485_760
    assert config.resolve_global_read_cap({"mcp_global_max_read_bytes": 4096}) == 4096
