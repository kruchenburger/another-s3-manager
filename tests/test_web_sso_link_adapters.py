"""Thin web adapter tests for the SSO link routes (ASM-91): status, code mapping, no echo."""

import logging

import pytest

from another_s3_manager import access
from another_s3_manager.access import users
from tests.access import sso_link_helpers as h
from tests.test_web_user_lifecycle import authenticate

SECRET_EMAIL = "Secret.Person@corp.example"
BAD_EMAIL = "secret\u2460person@corp.example"
BAD_PASSWORD = "short-secret-pw"


def url(user_id, tail=""):
    return f"/api/admin/users/by-id/{user_id}/sso-link{tail}"


@pytest.fixture
def stand(monkeypatch, app_client):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("ma")
    headers = authenticate(app_client, actor)
    return app_client, actor, target, headers


def test_admin_list_carries_sso_link_and_no_store(stand):
    client, actor, target, headers = stand
    response = client.get("/api/admin/users")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    entry = next(user for user in response.json()["users"] if user["id"] == target["id"])
    assert entry["sso_link"] == {"state": "none"} and entry["sso_waiting_first_login"] is False


def test_preview_candidates_and_pending_round_trip(stand, caplog):
    client, actor, target, headers = stand
    preview = client.get(url(target["id"]))
    assert preview.status_code == 200 and preview.headers["cache-control"] == "no-store"
    assert preview.json()["actions"] == ["merge", "pending"]
    candidates = client.get(url(target["id"], "/candidates"))
    assert candidates.status_code == 200 and candidates.headers["cache-control"] == "no-store"
    body = {"mode": "pending", "email": SECRET_EMAIL, "days": 7, "confirm": preview.json()["confirm"]["pending"]}
    with caplog.at_level(logging.DEBUG):
        created = client.post(url(target["id"]), json=body, headers=headers)
    assert created.status_code == 200, created.text
    assert created.headers["cache-control"] == "no-store"
    assert created.json()["user"]["sso_link"]["state"] == "pending"
    assert SECRET_EMAIL.lower() not in caplog.text
    preview = client.get(url(target["id"])).json()
    cancel = client.request(
        "DELETE", url(target["id"]), json={"confirm": preview["confirm"]["cancel"]}, headers=headers
    )
    assert cancel.status_code == 200 and cancel.json()["action"] == "cancel"


@pytest.mark.parametrize(
    "body,status,code",
    [
        ({"mode": "pending", "email": BAD_EMAIL, "days": 7}, 422, "INVALID_LINK_EMAIL"),
        ({"mode": "pending", "email": SECRET_EMAIL, "days": 0}, 422, "INVALID_LINK_DAYS"),
        ({"mode": "pending", "email": SECRET_EMAIL, "days": 7, "confirm": "v1.stale"}, 409, "LINK_STATE_CHANGED"),
        ({"mode": "merge", "source_id": 9999, "confirm": "x"}, 409, "LINK_STATE_CHANGED"),
        ({"mode": "other", "email": SECRET_EMAIL}, 400, "INVALID_LINK_MODE"),
    ],
)
def test_refusals_map_codes_and_never_echo_input(stand, body, status, code, caplog):
    client, actor, target, headers = stand
    with caplog.at_level(logging.DEBUG):
        response = client.post(url(target["id"]), json=body, headers=headers)
    assert response.status_code == status
    assert response.json()["detail"]["code"] == code
    for value in (SECRET_EMAIL, SECRET_EMAIL.lower(), BAD_EMAIL):
        assert value not in response.text and value not in caplog.text


@pytest.mark.parametrize("raw", [b"{not json " + SECRET_EMAIL.encode(), b"[1, 2]", b""])
def test_malformed_json_is_a_fixed_400(stand, raw, caplog):
    client, actor, target, headers = stand
    with caplog.at_level(logging.DEBUG):
        response = client.post(url(target["id"]), content=raw, headers={**headers, "content-type": "application/json"})
    assert response.status_code == 400
    assert response.json()["detail"] == {"code": "INVALID_JSON", "message": "The request body must be a JSON object."}
    assert SECRET_EMAIL not in response.text and SECRET_EMAIL not in caplog.text


def test_unlink_password_policy_and_codes_without_echo(stand, caplog):
    client, actor, target, headers = stand
    jit = h.sso_account("jit", "kc-jit")
    preview = client.get(url(jit["id"])).json()
    with caplog.at_level(logging.DEBUG):
        weak = client.request(
            "DELETE",
            url(jit["id"]),
            json={"confirm": preview["confirm"]["unlink"], "password": BAD_PASSWORD},
            headers=headers,
        )
    assert weak.status_code == 422 and weak.json()["detail"]["error"] == "Password does not meet policy"
    assert BAD_PASSWORD not in weak.text and BAD_PASSWORD not in caplog.text
    missing = client.request("DELETE", url(jit["id"]), json={"confirm": preview["confirm"]["unlink"]}, headers=headers)
    assert missing.json()["detail"]["code"] == "PASSWORD_REQUIRED"
    done = client.request(
        "DELETE",
        url(jit["id"]),
        json={"confirm": preview["confirm"]["unlink"], "password": "TempPassword1"},
        headers=headers,
    )
    assert done.status_code == 200 and done.json()["revoked_tokens"] == 0
    assert users.get_user_by_id(jit["id"])["must_change_password"] is True
    again = client.request("DELETE", url(jit["id"]), json={"confirm": "x"}, headers=headers)
    assert (again.status_code, again.json()["detail"]["code"]) == (409, "NOT_LINKED")
    assert client.get(url(9999)).status_code == 404


def test_auth_csrf_and_same_origin_are_decided_before_lookup(stand):
    client, actor, target, headers = stand
    member = h.local("member")
    authenticate(client, member)
    assert client.get(url(9999)).status_code == 403
    headers = authenticate(client, actor)
    assert client.post(url(9999), json={"mode": "pending"}).status_code == 403  # no CSRF header
    cross = client.post(url(9999), json={"mode": "pending"}, headers={**headers, "Sec-Fetch-Site": "cross-site"})
    assert cross.status_code == 403 and cross.json()["detail"]["code"] == "CROSS_SITE_REQUEST"
    client.cookies.clear()
    assert client.get(url(target["id"])).status_code == 401


def test_stale_actor_token_write_maps_like_a_stale_session(stand):
    client, actor, target, headers = stand
    member_headers = authenticate(client, users.get_user_by_id(target["id"]))
    users.update_user("ma", password_hash="other-hash")
    response = client.post("/api/me/tokens", json={"name": "late"}, headers=member_headers)
    assert response.status_code == 401
    assert access.list_account_tokens(users.get_user_by_id(target["id"]))[1] == 0
