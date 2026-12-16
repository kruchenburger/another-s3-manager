"""L2 consumption, epoch binding, J1 and the reserved marker in commit_login (ASM-91)."""

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest
from tests.access import sso_link_helpers as h

from another_s3_manager import access, config
from another_s3_manager.access import users
from another_s3_manager.access.oidc import identities, links
from another_s3_manager.database import session_scope
from another_s3_manager.models import User, UserIdentity

EMAIL = "ma@corp.example"


def login(sub="kc-ma", *, email=EMAIL, verified=True, groups=("data-team",), now=None, issuer=h.ISSUER):
    claims = {"iss": issuer, "sub": sub, "groups": list(groups)}
    if email is not None:
        claims["email"] = email
    if verified is not None:
        claims["email_verified"] = verified
    cfg = config.load_config(force_reload=True)
    token, refusal, _ = identities.commit_login(claims, cfg, access.oidc_settings(cfg), None, now=now)
    principal = access.authenticate_session(token) if token else None
    return principal, refusal


@pytest.fixture
def setup(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("ma", roles=("Default",))
    h.token(target["id"])
    h.pending(actor, target, email="MA@corp.example", days=1)
    return actor, users.get_user_by_id(target["id"])


def pending_rows():
    with session_scope() as session:
        return session.query(UserIdentity).filter(UserIdentity.subject.startswith(links.PENDING_MARKER)).count()


@pytest.mark.parametrize("mode", ["initial", "sync"])
def test_verified_first_login_lands_in_the_pending_account(setup, monkeypatch, mode, caplog):
    actor, target = setup
    h.set_config(mode=mode)
    with caplog.at_level(logging.INFO, logger="another_s3_manager.auth"):
        principal, refusal = login(email="Ma@Corp.Example")
    assert refusal is None and principal.id == target["id"]
    after = users.get_user_by_id(target["id"])
    assert (after["auth_source"], after["password_hash"]) == ("oidc", "!")
    assert after["mapping_mode_applied"] == mode
    assert after["session_epoch"] == target["session_epoch"] + 1
    assert h.active_tokens(target["id"]) == 1
    assert h.identities(target["id"]) == [
        {
            "id": h.identities(target["id"])[0]["id"],
            "user_id": target["id"],
            "subject": "kc-ma",
            "issuer": h.ISSUER,
            "email": EMAIL,
        }
    ]
    if mode == "sync":
        assert links.utc(after["sso_authz_valid_until"]) > datetime.now(UTC) + timedelta(days=6)
    assert f"OIDC outcome=linked user={target['id']} via=pending" in caplog.text
    assert EMAIL not in caplog.text
    # The next login takes the ordinary identity path.
    assert login()[0].id == target["id"]
    assert access.sso_link_preview(actor, target["id"])["sso_link"]["state"] == "linked"


def test_pending_password_change_revokes_tokens_at_consumption(setup):
    _, target = setup
    with session_scope() as session:
        session.get(User, target["id"]).must_change_password = True
    assert login()[0].id == target["id"]
    assert h.active_tokens(target["id"]) == 0


@pytest.mark.parametrize(
    "claims",
    [
        {"verified": False},
        {"verified": None},
        {"verified": "true"},
        {"email": None},
        {"email": 42},
        {"email": "mа@corp.example"},  # a Cyrillic lookalike never matches
    ],
)
def test_logins_that_never_match_go_to_jit_and_keep_the_row(setup, claims):
    _, target = setup
    principal, refusal = login(**claims)
    assert refusal is None and principal.id != target["id"]
    assert pending_rows() == 1


def test_flag_off_keeps_rows_unconsumed_and_back_on_revives_them(setup):
    _, target = setup
    h.set_config(email_linking=False)
    assert login(sub="first")[0].id != target["id"]
    assert pending_rows() == 1
    h.set_config(email_linking=True)
    assert login()[0].id == target["id"]


@pytest.mark.parametrize("offset,consumed", [(-1, True), (0, False), (1, False)])
def test_expiry_boundary_under_the_lock(setup, offset, consumed):
    _, target = setup
    with session_scope() as session:
        expiry = links.utc(session.query(UserIdentity).filter(UserIdentity.user_id == target["id"]).one().last_login_at)
    principal, _ = login(now=expiry + timedelta(seconds=offset))
    assert (principal.id == target["id"]) is consumed
    assert pending_rows() == 0


@pytest.mark.parametrize("event", ["password_change", "admin_reset", "console_local", "disable_enable"])
def test_security_events_invalidate_the_pending_link(setup, event):
    actor, target = setup
    if event == "password_change":
        users.update_user("ma", password_hash="other-hash")
    elif event == "admin_reset":
        access.update_account(actor, "ma", {"password_hash": "reset-hash", "must_change_password": True})
    elif event == "console_local":
        access.recover_local_account("ma", password="RecoveredPassword1")
    else:
        access.update_account(actor, "ma", {"is_disabled": True})
        access.update_account(actor, "ma", {"is_disabled": False})
    assert access.sso_link_preview(actor, target["id"])["sso_link"]["state"] == "pending_invalidated"
    principal, refusal = login()
    assert refusal is None and principal.id != target["id"]
    assert pending_rows() == 0


def test_promotion_to_admin_invalidates_and_consumption_deletes(setup):
    actor, target = setup
    access.update_account(actor, "ma", {"is_admin": True})
    assert access.sso_link_preview(actor, target["id"])["sso_link"]["state"] == "pending_invalidated"
    assert login()[0].id != target["id"]
    assert pending_rows() == 0
    assert users.get_user_by_id(target["id"])["auth_source"] == "local"


def test_disabled_target_refuses_and_keeps_the_row(setup):
    _, target = setup
    with session_scope() as session:
        session.get(User, target["id"]).is_disabled = True  # without an epoch bump
    assert login() == (None, "disabled")
    assert pending_rows() == 1


def test_ineligible_mapping_refuses_and_keeps_the_row(setup):
    assert login(groups=()) == (None, "no_access")
    assert pending_rows() == 1


def test_target_no_longer_local_drops_the_row(setup):
    _, target = setup
    with session_scope() as session:
        session.get(User, target["id"]).auth_source = "oidc"
    assert login()[0].id != target["id"]
    assert pending_rows() == 0


def test_issuer_change_and_return(setup, monkeypatch):
    actor, target = setup
    monkeypatch.setenv("OIDC_ISSUER", "https://new.example")
    assert access.sso_link_preview(actor, target["id"])["sso_link"] == {
        "state": "pending_issuer_changed",
        "email": EMAIL,
        "issuer_host": "op.example",
    }
    assert login(issuer="https://new.example")[0].id != target["id"]
    assert pending_rows() == 1
    monkeypatch.setenv("OIDC_ISSUER", h.ISSUER)
    assert login()[0].id == target["id"]


def test_reserved_marker_is_refused_before_any_lookup(setup, mocker):
    spy = mocker.spy(users, "write_scope")
    with session_scope() as session:
        subject = (
            session.query(UserIdentity.subject).filter(UserIdentity.subject.startswith(links.PENDING_MARKER)).scalar()
        )
    assert login(sub=subject) == (None, "no_access")
    assert spy.call_count == 0
    assert pending_rows() == 1


def test_conflicting_expired_row_beyond_the_purge_batch_is_deleted(setup):
    _, target = setup
    past = datetime.now(UTC) - timedelta(days=1)
    with session_scope() as session:
        for index in range(105):
            other = User(username=f"other-{index}", password_hash="x")
            session.add(other)
            session.flush()
            session.add(
                UserIdentity(
                    user_id=other.id,
                    issuer=h.ISSUER,
                    subject=links.pending_subject(h.ISSUER, f"p{index}@corp.example", 0),
                    email_at_link=f"p{index}@corp.example",
                    created_at=past,
                    last_login_at=past,
                )
            )
        row = session.query(UserIdentity).filter(UserIdentity.user_id == target["id"]).one()
        session.delete(row)
        session.flush()
        session.add(
            UserIdentity(
                user_id=target["id"],
                issuer=h.ISSUER,
                subject=links.pending_subject(h.ISSUER, EMAIL, target["session_epoch"]),
                email_at_link=EMAIL,
                created_at=past,
                last_login_at=past,
            )
        )
    assert login()[0].id != target["id"]
    assert h.identities(target["id"]) == []
    assert pending_rows() == 5  # at most 100 others purged per step


def test_two_concurrent_consumptions_bind_one_login(setup):
    _, target = setup
    start = Barrier(2)

    def attempt(sub):
        start.wait(timeout=10)
        return login(sub=sub)[0].id

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, ["kc-a", "kc-b"], timeout=30))
    assert results.count(target["id"]) == 1
    assert pending_rows() == 0


def test_consumption_materializes_a_legacy_generation(setup):
    _, target = setup
    with session_scope() as session:
        session.get(User, target["id"]).auth_generation = None
    principal, _ = login()
    assert principal.id == target["id"] and principal.user["auth_generation"]


@pytest.mark.parametrize(
    "email,verified,stored",
    [
        ("New@Corp.Example", True, "new@corp.example"),
        ("new@corp.example", False, None),
        ("new@corp.example", "yes", None),
        ("néw@corp.example", True, None),
        (None, True, None),
    ],
)
def test_jit_stores_only_a_verified_normalized_email(monkeypatch, email, verified, stored):
    h.configure(monkeypatch, email_linking=False)
    h.admin()
    principal, refusal = login(sub="kc-new", email=email, verified=verified)
    assert refusal is None
    assert h.identities(principal.id)[0]["email"] == stored


@pytest.mark.parametrize(
    "value,expected",
    [
        ("  A@B.co ", "a@b.co"),
        ("a①@b.co", None),
        ("a@b", None),
        ("@b.co", None),
        ("a@b@c.co", None),
        ("a b@c.co", None),
        ("a\t@c.co", None),
        ("a@c.co\x00", None),
        (None, None),
        (["a@b.co"], None),
        ("a" * 250 + "@b.co", None),
        ("a" * 240 + "@b.co", "a" * 240 + "@b.co"),
    ],
)
@pytest.mark.sqlite_only
def test_normalize_email(value, expected):
    assert links.normalize_email(value) == expected
