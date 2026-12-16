"""L1 merge, L2 creation and L3 unlink/cancel/remove at the Access service level (ASM-91)."""

import logging
from datetime import UTC, datetime, timedelta

import pytest
from tests.access import sso_link_helpers as h

from another_s3_manager import access, config
from another_s3_manager.access import users
from another_s3_manager.database import session_scope
from another_s3_manager.models import User, UserIdentity


def refused(code, function, *args, **kwargs):
    with pytest.raises(access.AccessDenied) as denied:
        function(*args, **kwargs)
    assert denied.value.code == code, denied.value.code
    return denied.value


# ----------------------------------------------------------------------- L1 merge


@pytest.mark.parametrize("mode", ["initial", "sync"])
def test_merge_moves_identity_deletes_source_and_keeps_target_tokens(monkeypatch, mode, caplog):
    h.configure(monkeypatch, mode=mode)
    actor = h.admin()
    kits = h.local("kits", roles=("Default",))
    h.token(kits["id"], "one")
    h.token(kits["id"], "two")
    jit = h.sso_account("kits-gojet-app", "kc-1", email="kits@corp.example")
    h.token(jit["id"], "jit")
    with caplog.at_level(logging.INFO, logger="another_s3_manager.auth"):
        result = h.merge(actor, kits, jit)
    assert result["removed"] == "kits-gojet-app"
    assert result["revoked_tokens"] == 1
    assert users.get_user_by_id(jit["id"]) is None
    after = users.get_user_by_id(kits["id"])
    assert (after["auth_source"], after["password_hash"], after["must_change_password"]) == ("oidc", "!", False)
    assert after["session_epoch"] == kits["session_epoch"] + 1
    assert after["auth_generation"] == kits["auth_generation"]
    assert after["allowed_roles"] == ["Default"]
    assert h.active_tokens(kits["id"]) == 2
    assert h.identities(kits["id"])[0]["subject"] == "kc-1"
    assert h.identities(kits["id"])[0]["email"] == "kits@corp.example"
    if mode == "sync":
        assert after["mapping_mode_applied"] == "sync"
        # Locked until the next SSO login applies the mapping.
        with pytest.raises(access.AuthenticationError) as locked:
            access.principal_for(kits["id"])
        assert locked.value.code == "SSO_AUTHZ_EXPIRED"
        assert result["user"]["sso_waiting_first_login"] is True
    else:
        assert after["mapping_mode_applied"] is None and after["sso_authz_valid_until"] is None
        access.principal_for(kits["id"])
    assert f"OIDC link action=merge user={kits['id']} removed={jit['id']}" in caplog.text
    assert "kc-1" not in caplog.text and "kits@corp.example" not in caplog.text


def test_merge_revokes_target_tokens_when_password_change_was_pending(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("ma")
    h.token(target["id"])
    with session_scope() as session:
        session.get(User, target["id"]).must_change_password = True
    jit = h.sso_account("ma-sso", "kc-ma")
    result = h.merge(actor, users.get_user_by_id(target["id"]), jit)
    assert result["revoked_tokens"] == 1
    assert h.active_tokens(target["id"]) == 0
    assert users.get_user_by_id(target["id"])["must_change_password"] is False


def test_merge_refusals(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("target")
    jit = h.sso_account("jit", "kc-jit")
    candidates = access.sso_link_candidates(actor, target["id"])["candidates"]
    confirm = candidates[0]["confirm"]
    refused("LINK_SAME_ACCOUNT", access.link_sso_merge, actor, target["id"], source_id=target["id"], confirm=confirm)
    refused("LINK_STATE_CHANGED", access.link_sso_merge, actor, target["id"], source_id=jit["id"], confirm="v1.x")
    refused("LINK_STATE_CHANGED", access.link_sso_merge, actor, target["id"], source_id=jit["id"], confirm=None)
    refused("LINK_STATE_CHANGED", access.link_sso_merge, actor, target["id"], source_id=9999, confirm=confirm)
    other_local = h.local("other-local")
    refused("SOURCE_NOT_SSO", access.link_sso_merge, actor, target["id"], source_id=other_local["id"], confirm=confirm)
    foreign = h.sso_account("foreign", "kc-f", issuer="https://old.example")
    refused("SOURCE_NOT_SSO", access.link_sso_merge, actor, target["id"], source_id=foreign["id"], confirm=confirm)
    refused("SOURCE_IS_SELF", access.link_sso_merge, actor, target["id"], source_id=actor["id"], confirm=confirm)
    disabled = h.sso_account("off", "kc-off", disabled=True)
    listed = {c["id"]: c for c in access.sso_link_candidates(actor, target["id"])["candidates"]}
    assert listed[disabled["id"]]["is_disabled"] is True
    refused(
        "SOURCE_DISABLED",
        access.link_sso_merge,
        actor,
        target["id"],
        source_id=disabled["id"],
        confirm=listed[disabled["id"]]["confirm"],
    )
    users.update_user("target", is_disabled=True)
    refused("LINK_TARGET_DISABLED", access.link_sso_merge, actor, target["id"], source_id=jit["id"], confirm=confirm)
    refused("NOT_LOCAL", access.link_sso_merge, actor, jit["id"], source_id=jit["id"], confirm=confirm)
    refused("account_not_found", access.link_sso_merge, actor, 9999, source_id=jit["id"], confirm=confirm)


def test_merge_into_admin_needs_typed_username_and_last_admin_is_refused(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    second = h.local("second-admin", is_admin=True)
    jit = h.sso_account("jit", "kc-jit")
    refused("CONFIRM_USERNAME_MISMATCH", h.merge, actor, second, jit, confirm_username="wrong")
    h.merge(actor, second, jit, confirm_username="jit")
    assert users.get_user_by_id(second["id"])["auth_source"] == "oidc"
    # Now `boss` is the last enabled local admin: self-link is refused.
    jit2 = h.sso_account("jit2", "kc-jit2")
    candidates = access.sso_link_candidates(actor, actor["id"])["candidates"]
    confirm = next(c["confirm"] for c in candidates if c["id"] == jit2["id"])
    refused(
        "LAST_LOCAL_ADMIN",
        access.link_sso_merge,
        actor,
        actor["id"],
        source_id=jit2["id"],
        confirm=confirm,
        confirm_username="jit2",
    )


def test_self_link_signs_the_actor_out(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    h.admin("backup")
    jit = h.sso_account("me-sso", "kc-me")
    h.merge(actor, actor, jit, confirm_username="me-sso")
    with pytest.raises(access.AuthenticationError):
        access.sso_link_preview(actor, actor["id"])


def test_stale_confirm_after_any_confirmed_change(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("target")
    jit = h.sso_account("jit", "kc-jit")
    confirm = access.sso_link_candidates(actor, target["id"])["candidates"][0]["confirm"]
    h.token(jit["id"])  # the source's PAT set changed
    refused("LINK_STATE_CHANGED", access.link_sso_merge, actor, target["id"], source_id=jit["id"], confirm=confirm)
    confirm = access.sso_link_candidates(actor, target["id"])["candidates"][0]["confirm"]
    users.update_user("jit", allowed_roles=[])  # grants changed
    refused("LINK_STATE_CHANGED", access.link_sso_merge, actor, target["id"], source_id=jit["id"], confirm=confirm)
    confirm = access.sso_link_candidates(actor, target["id"])["candidates"][0]["confirm"]
    h.set_config(mode="sync")  # mode changed
    refused("LINK_STATE_CHANGED", access.link_sso_merge, actor, target["id"], source_id=jit["id"], confirm=confirm)


def test_sqlite_identity_id_reuse_cannot_replay_a_token(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("target")
    first = h.sso_account("first", "kc-first")
    confirm = access.sso_link_candidates(actor, target["id"])["candidates"][0]["confirm"]
    with session_scope() as session:
        row = session.query(UserIdentity).filter(UserIdentity.user_id == first["id"]).one()
        identity_id = row.id
        session.delete(row)
        session.flush()
        session.add(UserIdentity(id=identity_id, user_id=first["id"], issuer=h.ISSUER, subject="kc-other"))
    refused("LINK_STATE_CHANGED", access.link_sso_merge, actor, target["id"], source_id=first["id"], confirm=confirm)


def test_candidates_list_only_current_issuer_sso_accounts(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("target")
    a = h.sso_account("a", "kc-a", email="a@corp.example")
    h.sso_account("old", "kc-old", issuer="https://old.example")
    h.local("plain")
    with session_scope() as session:
        session.query(UserIdentity).filter(UserIdentity.user_id == a["id"]).one().last_login_at = datetime.now(UTC)
    b = h.sso_account("b", "kc-b")
    result = access.sso_link_candidates(actor, target["id"])
    assert result["truncated"] is False
    assert [c["username"] for c in result["candidates"]] == ["a", "b"]
    assert result["candidates"][0]["email"] == "a@corp.example"
    assert result["candidates"][1]["id"] == b["id"]
    refused("NOT_LOCAL", access.sso_link_candidates, actor, a["id"])


# ----------------------------------------------------------------------- L2 creation


def test_pending_creation_and_refusals(monkeypatch, caplog):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("ma")
    preview = access.sso_link_preview(actor, target["id"])
    assert preview["actions"] == ["merge", "pending"]
    for days in (0, 181, True, 7.0, "7", None):
        refused("INVALID_LINK_DAYS", access.link_sso_pending, actor, target["id"], email="a@b.co", days=days)
    for email in ("a①@corp.example", "no-at", "a@@b.co", "@b.co", "a@nodot", "a b@c.de", 7, "x" * 250 + "@b.co"):
        refused("INVALID_LINK_EMAIL", access.link_sso_pending, actor, target["id"], email=email, days=7)
    refused("LINK_STATE_CHANGED", access.link_sso_pending, actor, target["id"], email="a@b.co", days=7, confirm="x")
    with caplog.at_level(logging.INFO, logger="another_s3_manager.auth"):
        result = h.pending(actor, target, email="  Ma@Corp.Example ", days=1)
    assert result["user"]["sso_link"]["state"] == "pending"
    assert result["user"]["sso_link"]["email"] == "ma@corp.example"
    assert f"OIDC link action=pending user={target['id']} days=1" in caplog.text
    assert "corp.example" not in caplog.text
    after = users.get_user_by_id(target["id"])
    assert after["auth_source"] == "local" and after["password_hash"] == "local-hash"
    assert after["session_epoch"] == target["session_epoch"]
    refused("ALREADY_LINKED", access.link_sso_pending, actor, target["id"], email="o@corp.example", days=7, confirm="x")
    other = h.local("other")
    refused("LINK_EMAIL_PENDING", h.pending, actor, other, email="MA@corp.example")
    h.sso_account("jit", "kc-jit", email="used@corp.example")
    refused("LINK_EMAIL_IN_USE", h.pending, actor, other, email="used@corp.example")


def test_pending_unavailable_reasons(monkeypatch):
    h.configure(monkeypatch, email_linking=False)
    actor = h.admin()
    target = h.local("ma")
    preview = access.sso_link_preview(actor, target["id"])
    assert preview["pending_unavailable_reason"] == "EMAIL_LINKING_OFF" and "pending" not in preview["actions"]
    refused("EMAIL_LINKING_OFF", access.link_sso_pending, actor, target["id"], email="a@b.co", days=7)
    h.set_config(email_linking=True)
    second = h.local("admin2", is_admin=True)
    assert access.sso_link_preview(actor, second["id"])["pending_unavailable_reason"] == "ADMIN_NEEDS_MERGE"
    refused("ADMIN_NEEDS_MERGE", access.link_sso_pending, actor, second["id"], email="a@b.co", days=7)
    users.update_user("ma", is_disabled=True)
    refused("LINK_TARGET_DISABLED", h.pending, actor, users.get_user_by_id(target["id"]))
    monkeypatch.delenv("OIDC_ISSUER")
    refused("SSO_NOT_CONFIGURED", access.link_sso_pending, actor, target["id"], email="a@b.co", days=7)


def test_expired_conflicting_row_is_deleted_and_dead_target_row_is_replaced(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    first, second = h.local("first"), h.local("second")
    h.pending(actor, first, email="p@corp.example")
    with session_scope() as session:
        row = session.query(UserIdentity).filter(UserIdentity.user_id == first["id"]).one()
        row.last_login_at = datetime.now(UTC) - timedelta(seconds=1)
    assert access.sso_link_preview(actor, first["id"])["sso_link"]["state"] == "pending_expired"
    h.pending(actor, second, email="p@corp.example")
    assert h.identities(first["id"]) == []
    # A dead row on the target itself is replaced by a new link.
    users.update_user("second", password_hash="new-hash")
    preview = access.sso_link_preview(actor, second["id"])
    assert preview["sso_link"]["state"] == "pending_invalidated"
    assert preview["actions"] == ["cancel", "merge", "pending"]
    h.pending(actor, users.get_user_by_id(second["id"]), email="p@corp.example")
    assert len(h.identities(second["id"])) == 1


# ----------------------------------------------------------------------- L3


def test_cancel_pending_and_remove_retained(monkeypatch, caplog):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("ma")
    h.token(target["id"])
    h.pending(actor, target)
    with caplog.at_level(logging.INFO, logger="another_s3_manager.auth"):
        result = h.unlink(actor, target)
    assert result["action"] == "cancel" and result["revoked_tokens"] == 0
    assert f"OIDC link action=cancel user={target['id']}" in caplog.text
    assert users.get_user_by_id(target["id"])["password_hash"] == "local-hash"
    refused("NOT_LINKED", access.unlink_sso, actor, target["id"], confirm="v1.x")
    # A retained identity (left by console --local) is removed and nothing else changes.
    jit = h.sso_account("retained", "kc-r")
    access.recover_local_account("retained", password="RecoveredPassword1")
    before = users.get_user_by_id(jit["id"])
    assert access.sso_link_preview(actor, jit["id"])["sso_link"]["state"] == "retained"
    result = h.unlink(actor, jit)
    assert result["action"] == "remove"
    assert users.get_user_by_id(jit["id"]) == before
    assert h.identities(jit["id"]) == []


@pytest.mark.parametrize("disabled", [False, True])
def test_unlink_makes_account_local_and_revokes_every_token(monkeypatch, disabled, caplog):
    h.configure(monkeypatch)
    actor = h.admin()
    jit = h.sso_account("jit", "kc-jit", disabled=disabled)
    if not disabled:
        h.token(jit["id"])
    else:
        with session_scope() as session:
            session.get(User, jit["id"]).is_disabled = False
        h.token(jit["id"])
        users.update_user("jit", is_disabled=True)
    before = users.get_user_by_id(jit["id"])
    refused("PASSWORD_REQUIRED", h.unlink, actor, before)
    with caplog.at_level(logging.INFO, logger="another_s3_manager.auth"):
        result = h.unlink(actor, before, password_hash=access.hash_password("TempPassword1"))
    assert result["action"] == "unlink" and result["revoked_tokens"] == 1
    after = users.get_user_by_id(jit["id"])
    assert after["auth_source"] == "local" and after["must_change_password"] is True
    assert after["mapping_mode_applied"] is None and after["sso_authz_valid_until"] is None
    assert after["session_epoch"] == before["session_epoch"] + 1
    assert after["is_disabled"] is disabled
    assert after["password_set_via"] == "ui"
    assert h.active_tokens(jit["id"]) == 0
    assert h.identities(jit["id"]) == []
    assert f"OIDC link action=unlink user={jit['id']}" in caplog.text


@pytest.mark.parametrize("policy", ["all", "admins", "off"])
@pytest.mark.parametrize("is_admin", [False, True])
@pytest.mark.parametrize("disabled", [False, True])
def test_unlink_precheck_uses_an_enabled_copy(monkeypatch, policy, is_admin, disabled):
    h.configure(monkeypatch, local_login=policy)
    actor = h.admin()
    jit = h.sso_account("jit", "kc-jit", is_admin=is_admin, disabled=disabled)
    preview = access.sso_link_preview(actor, jit["id"])
    allowed = policy == "all" or (policy == "admins" and is_admin)
    assert preview["unlink_unavailable_reason"] == (None if allowed else "LOCAL_LOGIN_UNAVAILABLE")
    call = (access.unlink_sso, actor, jit["id"])
    kwargs = {"confirm": preview["confirm"]["unlink"], "password_hash": access.hash_password("TempPassword1")}
    if allowed:
        call[0](*call[1:], **kwargs)
        assert users.get_user_by_id(jit["id"])["is_disabled"] is disabled
    else:
        error = refused("LOCAL_LOGIN_UNAVAILABLE", *call, **kwargs)
        assert f"LOCAL_LOGIN={policy}" in error.message


def test_linked_issuer_changed_can_still_be_unlinked(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    jit = h.sso_account("jit", "kc-jit", issuer="https://old.example")
    assert access.sso_link_preview(actor, jit["id"])["sso_link"]["state"] == "linked_issuer_changed"
    assert h.unlink(actor, jit, password_hash="hash")["action"] == "unlink"


def test_non_admin_and_stale_actor_are_refused_before_lookup(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    member = h.local("member")
    refused("admin_required", access.sso_link_preview, member, 9999)
    users.update_user("boss", password_hash="changed")
    with pytest.raises(access.AuthenticationError) as stale:
        access.sso_link_preview(actor, member["id"])
    assert stale.value.code == "SESSION_EPOCH_MISMATCH"


def test_admin_projection_lists_every_state(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    h.local("plain")
    h.pending(actor, h.local("waiting"))
    h.sso_account("jit", "kc-jit", email="jit@corp.example")
    states = access.sso_links_for_admin(config.load_config())
    by_name = {users.username_for_id(user_id): value["sso_link"] for user_id, value in states.items()}
    assert by_name["plain"] == {"state": "none"}
    assert by_name["waiting"]["state"] == "pending" and "last_login_at" not in by_name["waiting"]
    assert by_name["jit"]["state"] == "linked" and by_name["jit"]["subject"] == "kc-jit"
    assert by_name["jit"]["issuer_host"] == "op.example"


def test_without_sso_configured_states_are_not_issuer_changes(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    h.pending(actor, h.local("waiting"))
    h.sso_account("jit", "kc-jit")
    monkeypatch.delenv("OIDC_ISSUER")
    states = access.sso_links_for_admin(config.load_config())
    by_name = {users.username_for_id(user_id): value["sso_link"]["state"] for user_id, value in states.items()}
    assert by_name["waiting"] == "pending"
    assert by_name["jit"] == "linked"


def test_sso_account_without_identity_is_offered_no_link(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    jit = h.sso_account("jit", "kc-jit")
    with session_scope() as session:
        session.query(UserIdentity).filter(UserIdentity.user_id == jit["id"]).delete()
    preview = access.sso_link_preview(actor, jit["id"])
    assert preview["sso_link"]["state"] == "none"
    assert preview["actions"] == [] and preview["confirm"] == {}


def test_stale_actor_is_refused_before_pending_input_validation(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("member")
    users.update_user("boss", password_hash="changed")
    with pytest.raises(access.AuthenticationError) as stale:
        access.link_sso_pending(actor, target["id"], email="not an email", days=0, confirm="v1.x")
    assert stale.value.code == "SESSION_EPOCH_MISMATCH"
