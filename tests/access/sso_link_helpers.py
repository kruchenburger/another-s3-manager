"""Shared setup for the SSO link policy tests (not a test module)."""

from datetime import UTC, datetime, timedelta

from tests.settings_store import save_config

from another_s3_manager import access, config
from another_s3_manager.access import users
from another_s3_manager.database import session_scope
from another_s3_manager.models import ApiToken, User, UserIdentity, UserRole

ISSUER = "https://op.example"


def configure(monkeypatch, *, email_linking=True, mode="initial", issuer=ISSUER, local_login=None):
    monkeypatch.setenv("OIDC_ISSUER", issuer)
    monkeypatch.setenv("PUBLIC_URL", "https://asm.example")
    monkeypatch.setenv("OIDC_CLIENT_ID", "asm")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    if local_login is not None:
        monkeypatch.setenv("LOCAL_LOGIN", local_login)
    set_config(email_linking=email_linking, mode=mode)


def set_config(*, email_linking=True, mode="initial", rules=None):
    cfg = config.load_config(force_reload=True)
    oidc = {
        "role_mapping": {
            "mode": mode,
            "rules": rules or [{"claim": "groups", "value": "data-team", "roles": ["Default"]}],
        }
    }
    if email_linking is not None:
        oidc["email_linking"] = email_linking
    cfg["auth"] = {"oidc": oidc}
    save_config(cfg)


def admin(name="boss"):
    return users.create_user(name, "local-hash", is_admin=True, must_change_password=False)


def local(name, *, is_admin=False, must_change_password=False, roles=("Default",)):
    return users.create_user(
        name, "local-hash", is_admin=is_admin, allowed_roles=list(roles), must_change_password=must_change_password
    )


def sso_account(name, subject, *, issuer=ISSUER, email=None, roles=("Default",), disabled=False, is_admin=False):
    with session_scope() as session:
        row = User(
            username=name,
            password_hash="!",
            auth_source="oidc",
            must_change_password=False,
            is_admin=is_admin,
            is_disabled=disabled,
            mapping_mode_applied="initial",
            password_set_via="unknown",
        )
        session.add(row)
        session.flush()
        for role in roles:
            row.roles.append(UserRole(role_name=role))
        session.add(
            UserIdentity(
                user_id=row.id,
                issuer=issuer,
                subject=subject,
                email_at_link=email,
                last_login_at=datetime.now(UTC) - timedelta(hours=1),
            )
        )
        user_id = row.id
    return users.get_user_by_id(user_id)


def token(user_id, name="agent"):
    owner = users.get_user_by_id(user_id)
    created, plaintext = access.create_account_token(owner, name=name, is_read_only=True, max_read_bytes=100)
    return created.id, plaintext


def active_tokens(user_id):
    with session_scope() as session:
        return session.query(ApiToken).filter(ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None)).count()


def identities(user_id=None):
    with session_scope() as session:
        query = session.query(UserIdentity)
        if user_id is not None:
            query = query.filter(UserIdentity.user_id == user_id)
        return [
            {
                "id": row.id,
                "user_id": row.user_id,
                "subject": row.subject,
                "issuer": row.issuer,
                "email": row.email_at_link,
            }
            for row in query.order_by(UserIdentity.id)
        ]


def fresh(actor):
    """The actor as a new session would carry it after an epoch change."""
    return users.get_user_by_id(actor["id"])


def pending(actor, target, email="person@corp.example", days=7):
    confirm = access.sso_link_preview(actor, target["id"])["confirm"]["pending"]
    return access.link_sso_pending(actor, target["id"], email=email, days=days, confirm=confirm)


def merge(actor, target, source, confirm_username=None):
    candidates = access.sso_link_candidates(actor, target["id"])["candidates"]
    confirm = next(c["confirm"] for c in candidates if c["id"] == source["id"])
    return access.link_sso_merge(
        actor, target["id"], source_id=source["id"], confirm=confirm, confirm_username=confirm_username
    )


def unlink(actor, target, password_hash=None):
    preview = access.sso_link_preview(actor, target["id"])
    action = next(a for a in preview["actions"] if a in {"cancel", "remove", "unlink"})
    return access.unlink_sso(actor, target["id"], confirm=preview["confirm"][action], password_hash=password_hash)
