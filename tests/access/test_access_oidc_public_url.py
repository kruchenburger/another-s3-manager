"""PUBLIC_URL may carry the sub-path ASM is served under (ASM-86); Access stays unaware of the base."""

import pytest

from another_s3_manager import access


@pytest.fixture
def oidc_env(monkeypatch):
    monkeypatch.setenv("OIDC_ISSUER", "https://identity.example/realm")
    monkeypatch.setenv("OIDC_CLIENT_ID", "asm")
    monkeypatch.setenv("COOKIE_SECURE", "true")


@pytest.mark.parametrize(
    ("public", "normalized", "path"),
    [
        ("https://asm.example", "https://asm.example", ""),
        ("https://asm.example/", "https://asm.example", ""),
        ("https://asm.example/teamx", "https://asm.example/teamx", "/teamx"),
        ("https://asm.example/teamx/", "https://asm.example/teamx", "/teamx"),
        ("https://asm.example:8443/a/b", "https://asm.example:8443/a/b", "/a/b"),
    ],
)
def test_public_url_may_carry_path(monkeypatch, oidc_env, public, normalized, path):
    monkeypatch.setenv("PUBLIC_URL", public)
    settings = access.oidc_settings({})
    assert settings.public_url == normalized
    assert settings.public_path == path
    assert settings.redirect_uri == normalized + "/api/auth/oidc/callback"


@pytest.mark.parametrize(
    "public", ["https://asm.example/teamx?x=1", "https://asm.example/teamx?", "https://asm.example/teamx#f"]
)
def test_public_url_query_refused(monkeypatch, oidc_env, public):
    monkeypatch.setenv("PUBLIC_URL", public)
    with pytest.raises(ValueError):
        access.oidc_settings({})
