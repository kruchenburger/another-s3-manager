"""Every HTML document refuses framing (1.8.0, S11); sign-in and consent documents stay private."""

import pytest


@pytest.fixture
def spa_dir(tmp_path, monkeypatch):
    from another_s3_manager import main

    (tmp_path / "index.html").write_text("<html>spa</html>", encoding="utf-8")
    (tmp_path / "app.js").write_text("console.log(1)", encoding="utf-8")
    monkeypatch.setattr(main, "_SPA_DIR", tmp_path)
    return tmp_path


@pytest.mark.parametrize("path", ["/", "/login", "/oauth/consent", "/oauth/error", "/r/x/b/y"])
def test_spa_documents_refuse_framing(app_client, spa_dir, path):
    response = app_client.get(path)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"
    assert response.headers["x-frame-options"] == "DENY"
    private = path in {"/login", "/oauth/consent", "/oauth/error"}
    assert (response.headers.get("referrer-policy") == "no-referrer") is private
    assert (response.headers.get("cache-control") == "no-store") is private


def test_assets_are_unchanged(app_client, spa_dir):
    response = app_client.get("/app.js")
    assert response.status_code == 200
    assert "x-frame-options" not in response.headers
    assert "content-security-policy" not in response.headers


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/docs/oauth2-redirect"])
def test_framework_html_refuses_framing(app_client, path):
    response = app_client.get(path)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"
    assert response.headers["x-frame-options"] == "DENY"


def test_html_asset_refuses_framing(app_client, spa_dir):
    (spa_dir / "extra.html").write_text("<html>x</html>", encoding="utf-8")
    response = app_client.get("/extra.html")
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"
    assert response.headers["x-frame-options"] == "DENY"
