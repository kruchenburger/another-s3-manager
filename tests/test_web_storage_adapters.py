"""Thin web adapter tests: each route calls the Storage rule and maps its refusal unchanged.

The rules themselves are tested once in tests/storage/.
"""

from unittest.mock import Mock

import pytest

from another_s3_manager import storage
from tests.test_main import login


def _refuse(code="PATH_TRAVERSAL", message="refused by storage"):
    return Mock(side_effect=storage.InvalidPath(code, message))


def _no_s3(mocker):
    return mocker.patch("another_s3_manager.s3_client.get_s3_client", side_effect=AssertionError("Unexpected S3"))


def _request(client, route, headers, raw):
    if route == "upload":
        return client.post(
            "/api/buckets/bucket/upload",
            data={"key": raw, "role": "Default"},
            files={"file": ("f.txt", b"hello", "text/plain")},
            headers=headers,
        )
    return client.get(f"/api/buckets/bucket/{route}", params={"path": raw, "role": "Default"}, headers=headers)


@pytest.mark.parametrize("route", ["upload", "download", "presigned"])
def test_web_routes_call_storage_object_key(app_client, mocker, monkeypatch, route):
    _, headers = login(app_client)
    factory = _no_s3(mocker)
    rule = _refuse()
    monkeypatch.setattr(storage, "object_key", rule)
    response = _request(app_client, route, headers, " raw/key ")
    assert response.status_code == 400
    assert response.json() == {"detail": "refused by storage"}
    rule.assert_called_once_with(" raw/key ", mode="strict")
    factory.assert_not_called()


def test_web_list_calls_storage_folder_and_search(app_client, mocker, monkeypatch):
    _, headers = login(app_client)
    factory = _no_s3(mocker)
    folder = _refuse()
    monkeypatch.setattr(storage, "folder_path", folder)
    response = app_client.get("/api/buckets/bucket/files", params={"path": "docs/", "role": "Default"}, headers=headers)
    assert response.status_code == 400
    assert response.json() == {"detail": "refused by storage"}
    folder.assert_called_once_with("docs/", mode="strict")

    monkeypatch.setattr(storage, "folder_path", Mock(return_value="docs"))
    search = _refuse("SEARCH_INVALID_CHARS", "search refused by storage")
    monkeypatch.setattr(storage, "search_prefix", search)
    response = app_client.get(
        "/api/buckets/bucket/files",
        params={"path": "docs", "role": "Default", "client_load": 1, "search": "ab"},
        headers=headers,
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "search refused by storage"}
    search.assert_called_once_with("ab")
    factory.assert_not_called()


def test_web_delete_calls_storage_delete_target(app_client, mocker, monkeypatch):
    _, headers = login(app_client)
    delete = mocker.patch("another_s3_manager.main.delete_object_for_role")
    rule = _refuse("ROOT_PATH", "Cannot delete root path")
    monkeypatch.setattr(storage, "delete_target", rule)
    response = app_client.delete(
        "/api/buckets/bucket/files", params={"path": "dir/", "role": "Default"}, headers=headers
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "Cannot delete root path"}
    rule.assert_called_once_with("dir/", mode="strict")
    delete.assert_not_called()

    monkeypatch.setattr(storage, "delete_target", Mock(return_value="ruled/dir/"))
    delete.return_value = {"message": "ok", "count": 1}
    response = app_client.delete(
        "/api/buckets/bucket/files", params={"path": "dir/", "role": "Default"}, headers=headers
    )
    assert response.status_code == 200
    assert delete.call_args.args[2] == "ruled/dir/"


@pytest.mark.parametrize("stage", ["guard", "route"])
def test_web_upload_maps_upload_too_large(app_client, mocker, monkeypatch, stage):
    _, headers = login(app_client)
    factory = _no_s3(mocker)
    too_large = storage.UploadTooLarge(6, 5)
    # The body guard checks the declared Content-Length first, the route the true spooled size.
    rule = Mock(side_effect=[too_large] if stage == "guard" else [None, too_large])
    monkeypatch.setattr(storage, "check_upload_size", rule)
    response = _request(app_client, "upload", headers, "f.txt")
    assert response.status_code == 413
    assert response.json() == {"detail": "File size exceeds maximum allowed size of 100.0MB"}
    # The guard refusal stops the request before the route checks the spooled size again.
    assert rule.call_count == (1 if stage == "guard" else 2)
    assert rule.call_args.args[1] == 100 * 1024 * 1024
    if stage == "route":
        assert rule.call_args.args[0] == len(b"hello")
    factory.assert_not_called()


def test_web_presigned_maps_ttl_out_of_range(app_client, mocker, monkeypatch):
    _, headers = login(app_client)
    factory = _no_s3(mocker)
    rule = Mock(side_effect=storage.PresignedTtlOutOfRange(60, 120))
    monkeypatch.setattr(storage, "grant_presigned_ttl", rule)
    response = app_client.get(
        "/api/buckets/bucket/presigned",
        params={"path": "k", "role": "Default", "expires_in": 500},
        headers=headers,
    )
    assert response.status_code == 400
    assert response.json() == {
        "detail": {"code": "INVALID_EXPIRES_IN", "message": "expires_in must be between 60 and 120 seconds"}
    }
    rule.assert_called_once_with(500, default_ttl=3600, max_ttl=604800, out_of_range="reject")
    factory.assert_not_called()


def test_web_download_accepts_dot_pairs_inside_names_and_refuses_long_keys(app_client, moto_s3):
    _, headers = login(app_client)
    moto_s3.create_bucket(Bucket="dot-pairs")
    moto_s3.put_object(Bucket="dot-pairs", Key="dir/a..b.txt", Body=b"x")
    ok = app_client.get(
        "/api/buckets/dot-pairs/download", params={"path": "dir/a..b.txt", "role": "Default"}, headers=headers
    )
    assert ok.status_code == 200
    assert ok.content == b"x"
    long_key = app_client.get(
        "/api/buckets/dot-pairs/download", params={"path": "x" * 1025, "role": "Default"}, headers=headers
    )
    assert long_key.status_code == 400
    assert long_key.json() == {"detail": "Invalid path: key is longer than 1024 bytes"}


# M1: the SPA handler refuses only a whole ".." segment, so a folder deep link such as
# /r/x/b/y/p/report..dir reloads instead of failing with 400.
@pytest.fixture
def spa_dir(tmp_path, monkeypatch):
    from another_s3_manager import main

    (tmp_path / "index.html").write_text("<html>spa</html>", encoding="utf-8")
    monkeypatch.setattr(main, "_SPA_DIR", tmp_path)
    return tmp_path


def test_web_spa_deep_link_with_dot_pair_in_name(app_client, spa_dir):
    response = app_client.get("/r/x/b/y/p/report..dir")
    assert response.status_code == 200
    # serve_spa always injects <base href> and the base-path meta (ASM-86).
    assert response.text == '<base href="/"><meta name="asm-base-path" content=""><html>spa</html>'


@pytest.mark.parametrize("full_path", ["r/x/b/y/p/../etc", "../etc", "r/..", "r\\..\\etc"])
async def test_web_spa_refuses_dot_dot_segments(spa_dir, full_path):
    from fastapi import HTTPException

    from another_s3_manager import main

    with pytest.raises(HTTPException) as caught:
        await main.serve_spa(full_path)
    assert caught.value.status_code == 400


# I2: /api/config shows the default the routes actually grant (clamped by Storage into [floor, max]).
def test_web_config_shows_clamped_presigned_default(app_client, monkeypatch):
    from another_s3_manager import main

    _, headers = login(app_client)
    monkeypatch.setattr(main, "resolve_presigned_ttls", lambda config: (30, 3600))
    response = app_client.get("/api/config", headers=headers)
    assert response.status_code == 200
    assert response.json()["presigned_url_default_ttl"] == 60
    assert response.json()["presigned_url_max_ttl"] == 3600


# L1: a trailing "/" followed by whitespace is a single-key delete, never a recursive folder delete.
@pytest.mark.parametrize("raw,expected", [("a/ ", "a"), ("logs/\n", "logs"), ("dir/", "dir/")])
def test_web_delete_folder_signal_is_the_last_character(app_client, mocker, raw, expected):
    _, headers = login(app_client)
    delete = mocker.patch("another_s3_manager.main.delete_object_for_role", return_value={"message": "ok", "count": 1})
    response = app_client.delete("/api/buckets/bucket/files", params={"path": raw, "role": "Default"}, headers=headers)
    assert response.status_code == 200
    assert delete.call_args.args[2] == expected
