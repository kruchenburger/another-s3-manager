"""Every Access write that depends on the configuration notices a publication it lost to (ASM-14).

Each test lets the publication win after the decision was made and before the writer
transaction starts, with `config.json` and with the stored configuration as the authority.
"""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from sqlalchemy import func, select
from tests.access import sso_link_helpers as h
from tests.access import test_access_mcp_oauth_grants as oauth
from tests.configuration.stored_config import DatabaseStore, FileStore, before_write, write_rows
from tests.test_oidc_login_integration import begin, finish_callback_racing
from tests.test_web_user_lifecycle import authenticate

from another_s3_manager import access, config
from another_s3_manager.access import passwords, users
from another_s3_manager.database import session_scope
from another_s3_manager.models import ApiToken, OAuthGrant, User

DEFAULT = {"name": "Default", "type": "default"}
TEAM = {"name": "Team", "type": "default"}
PASSWORD = "Passw0rd-1"
LONG = {"password_min_length": 40}


@pytest.fixture(params=["file", "database"])
def open_store(request, monkeypatch):
    kind = {"file": FileStore, "database": DatabaseStore}[request.param]
    return lambda **settings: kind(monkeypatch, {"roles": [DEFAULT, TEAM], **settings})


def unrelated(store):
    """A publication that decides nothing here, different every time."""
    sizes = iter(range(1_000_001, 1_001_000))
    return lambda: store.change(max_file_size=next(sizes))


def refused(code, call, *args, **kwargs):
    with pytest.raises(access.AccessDenied) as error:
        call(*args, **kwargs)
    assert error.value.code == code


def count(model):
    with session_scope() as session:
        return session.scalar(select(func.count()).select_from(model))


def web_admin(client):
    actor = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    return authenticate(client, actor)


# --- Accounts and grants ---


def create_member(client, headers):
    form = {"username": "member", "password": PASSWORD, "allowed_roles": "Team", "must_change_password": "false"}
    return client.post("/api/admin/users", data=form, headers=headers)


def test_create_user_checks_the_grants_again(app_client, open_store, monkeypatch):
    store, headers = open_store(), web_admin(app_client)
    before_write(monkeypatch, lambda: store.change(roles=[DEFAULT]))
    response = create_member(app_client, headers)
    assert response.status_code == 400 and "Team" in response.json()["detail"]
    assert users.get_user_by_username("member") is None


def test_create_user_checks_the_password_policy_again(app_client, open_store, monkeypatch):
    store, headers = open_store(), web_admin(app_client)
    before_write(monkeypatch, lambda: store.change(**LONG))
    response = create_member(app_client, headers)
    assert response.status_code == 422 and response.json()["detail"]["failed_requirements"]
    assert users.get_user_by_username("member") is None


def test_an_unrelated_publication_only_repeats_the_decision(app_client, open_store, monkeypatch):
    store, headers = open_store(), web_admin(app_client)
    started = before_write(monkeypatch, unrelated(store))
    assert create_member(app_client, headers).status_code == 200
    assert users.get_user_by_username("member")["allowed_roles"] == ["Team"]
    assert len(started) == 2


def test_a_configuration_that_keeps_changing_is_a_503_and_writes_nothing(app_client, open_store, monkeypatch):
    store, headers = open_store(), web_admin(app_client)
    started = before_write(monkeypatch, unrelated(store), every=True)
    response = create_member(app_client, headers)
    assert response.status_code == 503
    assert response.json()["detail"] == {
        "code": "CONFIG_UNAVAILABLE",
        "message": "The configuration is being changed. Try again in a moment.",
    }
    assert users.get_user_by_username("member") is None
    assert len(started) == 3


def test_update_user_checks_the_grants_again(app_client, open_store, monkeypatch):
    store, headers = open_store(), web_admin(app_client)
    users.create_user("member", "hash", allowed_roles=["Default"], must_change_password=False)
    before_write(monkeypatch, lambda: store.change(roles=[DEFAULT]))
    response = app_client.put("/api/admin/users/member", data={"allowed_roles": "Default,Team"}, headers=headers)
    assert response.status_code == 400
    assert users.get_user_by_username("member")["allowed_roles"] == ["Default"]


def test_default_role_checks_the_role_again(app_client, open_store, monkeypatch):
    store = open_store()
    member = users.create_user("member", "hash", allowed_roles=["Default", "Team"], must_change_password=False)
    headers = authenticate(app_client, member)
    before_write(monkeypatch, lambda: store.change(roles=[DEFAULT]))
    response = app_client.put("/api/me/default-role", json={"role": "Team"}, headers=headers)
    assert response.status_code == 400
    assert users.get_user_by_username("member")["default_role"] is None


def test_admin_password_reset_checks_the_policy_again(app_client, open_store, monkeypatch):
    store, headers = open_store(), web_admin(app_client)
    users.create_user("member", "hash", must_change_password=False)
    before_write(monkeypatch, lambda: store.change(**LONG))
    response = app_client.put("/api/admin/users/member/password", json={"password": PASSWORD}, headers=headers)
    assert response.status_code == 422
    assert users.get_user_by_username("member")["password_hash"] == "hash"


def own_password():
    return users.create_user("member", access.hash_password("Old-pass-1"), must_change_password=False)


def test_own_password_change_checks_the_policy_again(open_store, monkeypatch):
    store, member = open_store(), own_password()
    policy = config.load_config()
    before_write(monkeypatch, lambda: store.change(**LONG))
    refused("password_policy", access.change_own_password, member, "Old-pass-1", PASSWORD, policy=policy)
    assert users.get_user_by_id(member["id"])["password_hash"] == member["password_hash"]


def test_own_password_change_hashes_once(open_store, monkeypatch):
    store, member = open_store(), own_password()
    policy = config.load_config()
    original, hashed = passwords.hash_password, []
    monkeypatch.setattr(passwords, "hash_password", lambda value: hashed.append(None) or original(value))
    before_write(monkeypatch, unrelated(store))
    access.change_own_password(member, "Old-pass-1", PASSWORD, policy=policy)
    assert access.verify_password(PASSWORD, users.get_user_by_id(member["id"])["password_hash"])
    assert len(hashed) == 1


def test_legacy_default_role_migration_decides_again(app_client, open_store, monkeypatch):
    from another_s3_manager import main

    store = open_store(default_role="Team")
    users.create_user("member", "hash", allowed_roles=["Default", "Team"], must_change_password=False)
    before_write(monkeypatch, lambda: store.change(default_role="Default"))
    main._migrate_legacy_default_role()
    assert users.get_user_by_username("member")["default_role"] == "Default"


def test_a_publication_waits_for_a_grant_write_and_prunes_its_result(monkeypatch):
    """In one process the grants lock orders both: the grant is written first, then pruned."""
    store = DatabaseStore(monkeypatch, {"roles": [DEFAULT, TEAM]})
    boss = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    lock, refused_entry = users.role_grants_lock, Event()

    class Watched:
        """The same lock for the publisher; tells when it was held by somebody else."""

        def __enter__(self):
            if not lock.acquire(blocking=False):
                refused_entry.set()
                lock.acquire()

        def __exit__(self, *_error):
            lock.release()

    monkeypatch.setattr(access, "role_grants_lock", Watched())

    def publish():
        return store.authority.publish_web({"roles": [DEFAULT]}, actor=boss, expected_generation=1)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with users.role_grants_lock:
            snapshot = config.load_config(force_reload=True)
            publication = pool.submit(publish)
            assert refused_entry.wait(10)
            users.create_user("member", "hash", allowed_roles=["Default", "Team"], config=snapshot)
            assert not publication.done()
        assert publication.result(30).generation == 2
    assert users.get_user_by_username("member")["allowed_roles"] == ["Default"]


@pytest.mark.parametrize("edit", [lambda file: file.unlink(), lambda file: file.write_text("{broken")])
def test_a_managed_file_that_became_unusable_prevents_the_write(app_client, monkeypatch, edit):
    """Nobody loaded the file since: the write itself has to look."""
    FileStore(monkeypatch, {"roles": [DEFAULT, TEAM]})
    headers = web_admin(app_client)
    started = before_write(monkeypatch, lambda: edit(config.CONFIG_FILE))
    response = create_member(app_client, headers)
    assert response.status_code == 503
    assert response.json()["detail"]["code"] in ("CONFIG_UNAVAILABLE", "CONFIG_INVALID")
    assert users.get_user_by_username("member") is None and len(started) == 1


def test_a_managed_file_is_not_read_inside_the_transaction_and_followed_after_it(monkeypatch):
    """An edit during the write counts as one made after it: no reload slips in before the commit."""
    store = FileStore(monkeypatch, {"roles": [DEFAULT, TEAM]})
    decided_on, done = config.load_config(), Event()

    def reload():
        roles = config.load_config()["roles"]
        done.set()
        return roles

    with ThreadPoolExecutor(max_workers=1) as pool:
        with users.write_scope(decided_on):
            store.change(roles=[DEFAULT])
            reloaded = pool.submit(reload)
            assert not done.wait(0.5)
        assert [role["name"] for role in reloaded.result(30)] == ["Default"]


# --- Local sign-in ---


@pytest.fixture
def local_sign_in(open_store, monkeypatch):
    """A store with SSO on, so local sign-in may be turned off, and the count of password checks."""
    sso_environment(monkeypatch)
    store = open_store(auth=sso())
    users.create_user("member", access.hash_password(PASSWORD), must_change_password=False)
    original, checks = passwords.verify_password, []
    monkeypatch.setattr(passwords, "verify_password", lambda *args: checks.append(None) or original(*args))
    return store, checks


@pytest.mark.parametrize(
    "policy,code,failed_attempts", [("off", "LOCAL_LOGIN_DISABLED", 0), ("admins", "invalid_password", 1)]
)
def test_local_sign_in_checks_the_policy_again(local_sign_in, monkeypatch, policy, code, failed_attempts):
    from another_s3_manager.access import service

    store, checks = local_sign_in
    before_write(monkeypatch, lambda: store.change(auth={**sso(), "local_login": policy}))
    refused(code, access.authenticate_local, "member", PASSWORD, config.load_config())
    assert service._login_attempts.get("member", {}).get("failed_count", 0) == failed_attempts
    assert len(checks) == 1


@pytest.mark.parametrize("policy_before", ["admins", "all"], ids=["confirmation", "configuration-retry"])
def test_local_sign_in_judges_the_account_as_it_is_now(local_sign_in, monkeypatch, policy_before):
    """An administrator demoted while the password is checked, with or without a policy change."""
    store, checks = local_sign_in
    users.update_user("member", is_admin=True)
    admins_only = {**sso(), "local_login": "admins"}
    store.change(auth={**sso(), "local_login": policy_before})
    assert access.authenticate_local("member", PASSWORD, config.load_config()).username == "member"
    checks.clear()

    def demote():
        users.update_user("member", is_admin=False)
        if policy_before != "admins":
            store.change(auth=admins_only)

    before_write(monkeypatch, demote)
    refused("invalid_password", access.authenticate_local, "member", PASSWORD, config.load_config())
    assert len(checks) == 1


def test_local_sign_in_survives_an_unrelated_publication(local_sign_in, monkeypatch):
    store, checks = local_sign_in
    started = before_write(monkeypatch, unrelated(store))
    assert access.authenticate_local("member", PASSWORD, config.load_config()).username == "member"
    assert (len(checks), len(started)) == (1, 2)


def test_web_sign_in_under_a_moving_configuration_is_a_503(app_client, local_sign_in, monkeypatch):
    store, checks = local_sign_in
    before_write(monkeypatch, unrelated(store), every=True)
    response = app_client.post("/api/login", data={"username": "member", "password": PASSWORD})
    assert response.status_code == 503 and response.json()["detail"]["code"] == "CONFIG_UNAVAILABLE"
    assert "set-cookie" not in response.headers and len(checks) == 1


# --- Personal tokens ---


def test_token_creation_checks_the_policy_again(open_store, monkeypatch):
    store = open_store()
    member = users.create_user("member", "hash", must_change_password=False)
    before_write(monkeypatch, lambda: store.change(mcp_oauth={"personal_tokens": "off"}))
    with pytest.raises(access.TokenError) as error:
        access.create_account_token(member, name="agent", is_read_only=True, max_read_bytes=100)
    assert error.value.code == "pat_not_allowed"
    assert count(ApiToken) == 0


# --- Console recovery ---


def test_local_recovery_checks_the_policy_again(open_store, monkeypatch):
    store = open_store()
    users.create_user("member", "hash", must_change_password=False)
    before_write(monkeypatch, lambda: store.change(**LONG))
    refused("password_policy", access.recover_local_account, "member", password=PASSWORD)
    assert users.get_user_by_username("member")["password_hash"] == "hash"


def test_admin_reset_checks_the_policy_again(open_store, monkeypatch, capsys):
    from another_s3_manager.reset_admin_password import main

    store = open_store()
    users.create_user("admin", "hash", is_admin=True, must_change_password=False)
    before_write(monkeypatch, lambda: store.change(**LONG))
    with pytest.raises(SystemExit) as stopped:
        main([PASSWORD, "--yes"])
    assert stopped.value.code == 1 and PASSWORD not in capsys.readouterr().err
    assert users.get_user_by_username("admin")["password_hash"] == "hash"


def test_recovery_works_while_the_stored_configuration_is_unreadable(monkeypatch):
    DatabaseStore(monkeypatch, {"roles": [DEFAULT]})
    users.create_user("member", "hash", must_change_password=False)
    write_rows("{broken", generation=2)
    access.recover_local_account("member", password=PASSWORD)
    assert access.verify_password(PASSWORD, users.get_user_by_username("member")["password_hash"])


# --- SSO links ---


def sso(*, email_linking=True, mode="initial", roles=("Default",)):
    rules = [{"claim": "groups", "value": "data-team", "roles": list(roles)}]
    return {"oidc": {"email_linking": email_linking, "role_mapping": {"mode": mode, "rules": rules}}}


def sso_environment(monkeypatch):
    monkeypatch.setenv("OIDC_ISSUER", h.ISSUER)
    monkeypatch.setenv("PUBLIC_URL", "https://asm.example")
    monkeypatch.setenv("OIDC_CLIENT_ID", "asm")
    monkeypatch.setenv("COOKIE_SECURE", "true")


@pytest.fixture
def linking(open_store, monkeypatch):
    sso_environment(monkeypatch)
    return open_store(auth=sso()), h.admin()


def test_link_preview_shows_one_current_configuration(linking, monkeypatch):
    store, actor = linking
    target = h.local("kits")
    before_write(monkeypatch, lambda: store.change(auth=sso(email_linking=False)))
    preview = access.sso_link_preview(actor, target["id"])
    assert preview["email_linking"] is False and "pending" not in preview["confirm"]


def test_pending_link_checks_the_settings_again(linking, monkeypatch):
    store, actor = linking
    target = h.local("kits")
    confirm = access.sso_link_preview(actor, target["id"])["confirm"]["pending"]
    before_write(monkeypatch, lambda: store.change(auth=sso(email_linking=False)))
    link = {"email": "person@corp.example", "days": 7, "confirm": confirm}
    refused("EMAIL_LINKING_OFF", access.link_sso_pending, actor, target["id"], **link)
    assert h.identities() == []


def test_merge_confirmed_under_another_mode_is_refused(linking, monkeypatch):
    store, actor = linking
    target, source = h.local("kits"), h.sso_account("kits-sso", "kc-kits")
    (candidate,) = access.sso_link_candidates(actor, target["id"])["candidates"]
    before_write(monkeypatch, lambda: store.change(auth=sso(mode="sync")))
    link = {"source_id": source["id"], "confirm": candidate["confirm"]}
    refused("LINK_STATE_CHANGED", access.link_sso_merge, actor, target["id"], **link)
    assert [row["user_id"] for row in h.identities()] == [source["id"]]


def test_unlink_checks_the_password_policy_again(linking, monkeypatch):
    store, actor = linking
    jit = h.sso_account("jit", "kc-jit")
    confirm = access.sso_link_preview(actor, jit["id"])["confirm"]["unlink"]
    before_write(monkeypatch, lambda: store.change(**LONG))
    secret = {"password": PASSWORD, "password_hash": access.hash_password(PASSWORD)}
    refused("password_policy", access.unlink_sso, actor, jit["id"], confirm=confirm, **secret)
    assert users.get_user_by_id(jit["id"])["auth_source"] == "oidc" and len(h.identities()) == 1


def test_a_link_change_runs_its_body_once_after_a_retry(linking, monkeypatch):
    store, actor = linking
    target = h.local("kits")
    confirm = access.sso_link_preview(actor, target["id"])["confirm"]["pending"]
    started = before_write(monkeypatch, unrelated(store))
    access.link_sso_pending(actor, target["id"], email="person@corp.example", days=7, confirm=confirm)
    assert len(h.identities(target["id"])) == 1 and len(started) == 2


# --- OIDC sign-in ---


def test_oidc_login_maps_with_the_published_rules_and_exchanges_once(oidc, open_store, monkeypatch):
    store = open_store(auth=sso())
    query, cookies = begin(oidc)
    before_write(monkeypatch, lambda: store.change(auth=sso(roles=("Team",))))
    assert asyncio.run(access.complete_oidc_login(query, cookies)).session
    assert users.get_user_by_username("reader")["allowed_roles"] == ["Team"]
    assert oidc.calls == 1


def test_oidc_login_refused_by_the_published_rules_creates_nobody(oidc, open_store, monkeypatch):
    store = open_store(auth=sso())
    query, cookies = begin(oidc)
    others = [{"claim": "groups", "value": "others", "roles": ["Team"]}]
    before_write(monkeypatch, lambda: store.change(auth={"oidc": {"role_mapping": {"rules": others}}}))
    result = asyncio.run(access.complete_oidc_login(query, cookies))
    assert result.code == "no_access" and result.session is None
    assert users.get_user_by_username("reader") is None


def test_oidc_login_never_commits_under_a_moving_configuration(oidc, open_store, monkeypatch):
    store = open_store(auth=sso())
    query, cookies = begin(oidc)
    before_write(monkeypatch, unrelated(store), every=True)
    with pytest.raises(access.ConfigurationChanged):
        asyncio.run(access.complete_oidc_login(query, cookies))
    assert users.get_user_by_username("reader") is None and oidc.calls == 1


def test_delayed_callback_uses_the_configuration_published_meanwhile(oidc, open_store, monkeypatch):
    store = open_store(auth=sso())
    result = finish_callback_racing(oidc, monkeypatch, lambda: store.change(auth=sso(roles=("Team",))))
    assert result.session and oidc.calls == 1
    assert users.get_user_by_username("reader")["allowed_roles"] == ["Team"]


# --- MCP OAuth ---


def oauth_section(**changes):
    client = {"id": oauth.CLIENT, "name": "CLI", "redirect_uris": ["http://127.0.0.1/callback"]}
    return {"enabled": True, "clients": [client], **changes}


@pytest.fixture
def oauth_store(open_store, monkeypatch):
    monkeypatch.setenv("PUBLIC_URL", oauth.PUBLIC)
    return open_store(mcp_oauth=oauth_section())


def grant():
    with session_scope() as session:
        row = session.scalars(select(OAuthGrant)).one()
        session.expunge(row)
        return row


def test_approval_is_decided_again_and_the_request_survives(oauth_store, monkeypatch):
    actor = oauth._actor()
    start = oauth._authorize()

    def approve():
        return access.decide_authorization(actor, start.request_id, start.binding, approve=True, allow_write=True)

    with monkeypatch.context() as patch:
        before_write(patch, lambda: oauth_store.change(mcp_oauth=oauth_section(enabled=False)))
        assert oauth._token_error(approve) == "OAUTH_UNAVAILABLE"
    oauth_store.change(mcp_oauth=oauth_section())
    assert "code=" in approve()


def test_redemption_is_decided_again(oauth_store, monkeypatch):
    code = oauth._code(oauth._actor())
    before_write(monkeypatch, lambda: oauth_store.change(mcp_oauth=oauth_section(clients=[])))
    assert oauth._token_error(oauth._exchange, code) == "invalid_grant"
    assert count(OAuthGrant) == 0


def test_redemption_takes_the_published_lifetimes(oauth_store, monkeypatch):
    code = oauth._code(oauth._actor())
    shorter = oauth_section(grant_days=3, access_token_minutes=5)
    before_write(monkeypatch, lambda: oauth_store.change(mcp_oauth=shorter))
    assert oauth._exchange(code)["expires_in"] == 300
    row = grant()
    assert (row.expires_at - row.created_at).days == 3


def test_refresh_is_decided_again(oauth_store, monkeypatch):
    body = oauth._connected(oauth._actor())
    with monkeypatch.context() as patch:
        before_write(patch, lambda: oauth_store.change(mcp_oauth=oauth_section(enabled=False)))
        assert oauth._token_error(oauth._refresh, body["refresh_token"]) == "invalid_grant"
    # Off keeps the grant: the same refresh token works once it is on again.
    assert grant().revoked_at is None
    oauth_store.change(mcp_oauth=oauth_section(access_token_minutes=5))
    assert oauth._refresh(body["refresh_token"])["expires_in"] == 300


def test_use_does_not_revoke_for_a_policy_just_relaxed(oauth_store, monkeypatch):
    body = oauth._connected(oauth._actor())
    oauth_store.change(mcp_oauth=oauth_section(clients=[]))
    before_write(monkeypatch, lambda: oauth_store.change(mcp_oauth=oauth_section()))
    assert oauth._use(body["access_token"]).kind == "oauth"
    assert grant().revoked_at is None


def test_use_still_revokes_for_the_current_policy(oauth_store, monkeypatch):
    body = oauth._connected(oauth._actor())
    oauth_store.change(mcp_oauth=oauth_section(clients=[]))
    before_write(monkeypatch, unrelated(oauth_store))
    assert oauth._refused(body["access_token"]) == "oauth_invalid_token"
    assert grant().revoked_reason == "client_policy"


# --- What carries no check ---


@pytest.mark.parametrize("decided_on", [None, {"roles": []}])
def test_a_plain_dictionary_confirms_nothing(decided_on):
    with users.write_scope(decided_on) as session:
        assert session.scalar(select(func.count()).select_from(User)) == 0
