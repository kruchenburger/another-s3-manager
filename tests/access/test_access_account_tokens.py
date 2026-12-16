from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from another_s3_manager import access
from another_s3_manager.database import session_scope
from another_s3_manager.models import ApiToken, User


@pytest.fixture
def actors():
    from another_s3_manager.access import users

    with session_scope() as session:
        owner = User(username="owner", password_hash="x")
        admin = User(username="admin", password_hash="x", is_admin=True)
        session.add_all([owner, admin])
        session.flush()
        ids = owner.id, admin.id
    # S1: PAT management rechecks the actor as a session carries it (identity and epoch).
    return users.get_user_by_id(ids[0]), users.get_user_by_id(ids[1])


def issue(actor, name="agent", **kwargs):
    return access.create_account_token(actor, name=name, is_read_only=True, max_read_bytes=100, **kwargs)


def test_two_issuers_compete_for_one_remaining_slot(actors, mocker):
    from another_s3_manager.access import users

    owner, _ = actors
    for i in range(9):
        issue(owner, f"existing-{i}")
    start = Barrier(2)
    lock = mocker.spy(users, "begin_write")

    def create(name):
        start.wait(timeout=10)
        try:
            issue(owner, name)
        except access.TokenError as error:
            return error.code
        return "issued"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(create, ["first", "second"], timeout=15))
    assert sorted(results) == ["issued", "token_limit"]
    assert lock.call_count == 2
    assert access.list_account_tokens(owner)[1] == 10


def test_concurrent_revoke_and_update_have_one_serial_outcome(actors, mocker):
    from another_s3_manager.access import users

    owner, _ = actors
    token, _ = issue(owner)
    start = Barrier(2)
    lock = mocker.spy(users, "begin_write")

    def revoke():
        start.wait(timeout=10)
        access.revoke_account_token(owner, token.id)

    def update():
        start.wait(timeout=10)
        try:
            access.update_account_token(owner, token.id, name="new", is_read_only=False, max_read_bytes=200)
        except access.TokenError as error:
            assert error.code == "token_revoked"
            return "agent", True, 100
        return "new", False, 200

    with ThreadPoolExecutor(max_workers=2) as pool:
        revoked, updated = pool.submit(revoke), pool.submit(update)
        revoked.result(timeout=15)
        expected = updated.result(timeout=15)
    assert lock.call_count == 2
    with session_scope() as session:
        row = session.get(ApiToken, token.id)
        assert row.revoked_at is not None
        assert (row.name, row.is_read_only, row.max_read_bytes) == expected


def test_actor_is_bound_by_account_identity_and_admin_issuance_keeps_owner_generation(actors):
    owner, admin = actors
    # S1 supersedes the username-only lookup: an identity from another account is refused.
    with pytest.raises(access.AuthenticationError) as replaced:
        issue({**owner, "id": admin["id"]})
    assert replaced.value.code == "ACCOUNT_REPLACED"
    token, _ = issue(owner)
    assert token.user_id == owner["id"]
    with session_scope() as session:
        # Admin issuance for a legacy owner must not materialize the owner's generation.
        session.get(User, owner["id"]).auth_generation = None
    other, _ = issue(admin, "second", target_user_id=owner["id"])
    updated, username = access.update_account_token(admin, other.id, as_admin=True, is_read_only=False)
    assert (updated.user_id, updated.is_read_only, username) == (owner["id"], False, "owner")
    rows, used, limit = access.list_account_tokens(owner)
    assert {row.id for row in rows} == {token.id, other.id}
    assert (used, limit) == (2, 10)
    with session_scope() as session:
        assert session.get(User, owner["id"]).auth_generation is None


def test_admin_check_precedes_target_lookup_and_actor_lookup_precedes_update(actors):
    owner, admin = actors
    with pytest.raises(access.TokenError) as denied:
        issue(owner, target_user_id=999)
    assert denied.value.code == "admin_required"
    with pytest.raises(access.TokenError) as missing:
        issue(admin, target_user_id=999)
    assert (missing.value.code, str(missing.value)) == ("user_not_found", "User with id 999 not found")
    # An actor whose row now carries another name is a replaced account (S1), checked
    # inside the writer transaction before the token lookup.
    with pytest.raises(access.AuthenticationError) as actor:
        access.update_account_token({**admin, "username": "gone"}, 999, as_admin=True, name="renamed")
    assert actor.value.code == "ACCOUNT_REPLACED"


def test_rename_after_multiple_revoked_namesakes(actors):
    owner, _ = actors
    for _ in range(3):
        token, _ = issue(owner)
        access.revoke_account_token(owner, token.id)
    active, _ = issue(owner, "other")
    access.update_account_token(owner, active.id, name="agent")
    rows, _, _ = access.list_account_tokens(owner)
    assert [(row.id, row.name) for row in rows] == [(active.id, "agent")]
    with pytest.raises(access.TokenError) as duplicate:
        issue(owner)
    assert duplicate.value.code == "name_conflict"


def test_limit_precedes_name_conflict_and_revoke_releases_name_and_slot(actors):
    owner, admin = actors
    first, _ = issue(owner)
    with pytest.raises(access.TokenError) as duplicate:
        issue(admin, target_user_id=owner["id"])
    assert duplicate.value.code == "name_conflict"
    for i in range(9):
        issue(owner, f"agent-{i}")
    with pytest.raises(access.TokenError) as full:
        issue(owner)
    assert (full.value.code, str(full.value)) == (
        "token_limit",
        "Token limit reached (10). Revoke unused tokens first.",
    )
    access.revoke_account_token(admin, first.id, as_admin=True)
    replacement, _ = issue(owner)
    assert replacement.id != first.id
    assert access.list_account_tokens(owner)[1] == 10


@pytest.mark.parametrize(
    ("fields", "code", "message"),
    [
        ({}, "no_fields", "no fields to update"),
        ({"max_read_bytes": 0}, "read_cap_out_of_range", "max_read_bytes out of range"),
        ({"name": "x"}, "token_not_found", "Token 999 not found"),
    ],
)
def test_update_validates_fields_before_token_lookup(actors, fields, code, message):
    with pytest.raises(access.TokenError) as refused:
        access.update_account_token(actors[0], 999, **fields)
    assert (refused.value.code, str(refused.value)) == (code, message)


def test_self_service_checks_ownership_even_for_admin_before_reporting_revocation(actors):
    owner, admin = actors
    token, _ = issue(owner)
    with pytest.raises(access.TokenError) as denied:
        access.revoke_account_token(admin, token.id)
    assert denied.value.code == "revoke_forbidden"
    access.revoke_account_token(owner, token.id)
    with pytest.raises(access.TokenError) as denied:
        access.update_account_token(admin, token.id, name="changed")
    assert denied.value.code == "update_forbidden"
    with pytest.raises(access.TokenError) as revoked:
        access.update_account_token(admin, token.id, as_admin=True, name="changed")
    assert (revoked.value.code, str(revoked.value)) == ("token_revoked", f"Token {token.id} is revoked")


def test_admin_update_reads_owner_after_commit(actors, monkeypatch):
    from another_s3_manager.access import users

    owner, admin = actors
    token, _ = issue(owner)

    def vanished(user_id):
        assert user_id == owner["id"]
        rows, _, _ = access.list_account_tokens(owner)
        assert [row.name for row in rows] == ["changed"]
        return None

    monkeypatch.setattr(users, "username_for_id", vanished)
    with pytest.raises(access.TokenError) as missing:
        access.update_account_token(admin, token.id, as_admin=True, name="changed")
    assert (missing.value.code, str(missing.value)) == (
        "owner_not_found",
        f"Owner of token {token.id} no longer exists",
    )


@pytest.mark.parametrize(
    ("code", "text", "status"), [("token_not_found", "out of range", 404), ("no_fields", "gone", 400)]
)
@pytest.mark.sqlite_only
def test_web_token_status_uses_code_even_if_message_changes(code, text, status):
    from another_s3_manager.auth import map_web_token_error

    error = map_web_token_error(access.TokenError(code, text))
    assert (error.status_code, error.detail) == (status, text)


@pytest.mark.parametrize(
    ("route", "detail"),
    [
        ("me", "Token name 'agent' already exists"),
        ("admin", "Token name 'agent' already exists for this user"),
    ],
)
def test_web_token_details_depend_on_route_and_operation(app_client, route, detail):
    from another_s3_manager import auth, users

    actor = users.create_user("operator", "hash", is_admin=True, must_change_password=False)
    session = access.issue_session(access.Principal(actor), method="pwd", lifetime_minutes=5)
    app_client.cookies.set(auth.session_cookie_name(), session)
    headers = {"X-CSRF-Token": access.decode_session_payload(session)["csrf_token"]}
    issue(actor)
    other, _ = issue(actor, "other")
    url = f"/api/{route}/tokens"
    payload = {"name": "agent"}
    if route == "admin":
        payload["user_id"] = actor["id"]
    duplicate = app_client.post(url, json=payload, headers=headers)
    rename = app_client.put(f"{url}/{other.id}", json={"name": "agent"}, headers=headers)
    for response in (duplicate, rename):
        assert (response.status_code, response.json()) == (409, {"detail": detail})
    missing = app_client.put(f"{url}/999", json={"name": "other"}, headers=headers)
    assert (missing.status_code, missing.json()) == (404, {"detail": "Token 999 not found"})
    revoke = app_client.delete(f"{url}/999", headers=headers)
    assert (revoke.status_code, revoke.json()) == (404, {"detail": "Token not found"})
