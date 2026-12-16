"""Seed release-specific state for the CI rollback check (ci.yml, build-check job).

Each release that adds stored state adds rows here, written through that
release's own Access API, so the job proves the previous release still starts
on the new state and still serves the accounts that existed before. An
intentional break uses the ROLLBACK_BASE override and a CHANGELOG entry
instead (AGENTS.md, "Versioning").

The script is piped into the current image on stdin and never copied into it:

    docker exec -i -e ROLLBACK_MERGE_TARGET=... asm-rollback python - < scripts/ci/rollback-fixture.py

It runs in its own Python process against the container's data directory and
config.json. The job creates the plain local accounts (and their tokens) over
HTTP first; this script adds only what needs the Access API.

1.7.0 rows:
- a config with mode "initial", one admit-only rule and one mixed rule
  (roles + admit), finally written with email_linking false;
- an L1 merge: an SSO account with a real identity of the current issuer is
  merged into the local account ROLLBACK_MERGE_TARGET, which keeps its PAT;
- an L2 pending link on the local account ROLLBACK_PENDING_TARGET, which keeps
  its password.

Prints nothing secret; progress goes to stderr.
"""

import os

# A fake HTTPS OIDC configuration for this process only, set before the app is
# imported. None of the calls below touch the network.
os.environ.update(
    {
        "OIDC_ISSUER": "https://idp.rollback.test",
        "PUBLIC_URL": "https://asm.rollback.test",
        "OIDC_CLIENT_ID": "asm",
        "COOKIE_SECURE": "true",
    }
)

import json  # noqa: E402
import sys  # noqa: E402
from datetime import UTC, datetime  # noqa: E402

from sqlalchemy import select  # noqa: E402

from another_s3_manager import access, config  # noqa: E402
from another_s3_manager.constants import CONFIG_FILE  # noqa: E402
from another_s3_manager.database import begin_write, session_scope  # noqa: E402
from another_s3_manager.models import User, UserIdentity  # noqa: E402

ISSUER = os.environ["OIDC_ISSUER"]
ADMIN = os.environ.get("ROLLBACK_ADMIN", "admin")
MERGE_TARGET = os.environ["ROLLBACK_MERGE_TARGET"]
PENDING_TARGET = os.environ["ROLLBACK_PENDING_TARGET"]
SSO_SOURCE = os.environ.get("ROLLBACK_SSO_SOURCE", "rollback-sso-duplicate")
PENDING_EMAIL = os.environ.get("ROLLBACK_PENDING_EMAIL", "rollback-pending@example.test")


def log(message):
    print(f"rollback-fixture: {message}", file=sys.stderr)


def fail(message):
    log(message)
    sys.exit(1)


def user_id(username):
    with session_scope() as session:
        found = session.scalar(select(User.id).where(User.username == username))
    if found is None:
        fail(f"account {username} does not exist")
    return found


def admin_actor():
    """The admin as a session carries it, re-read before every action."""
    return access.principal_for(user_id(ADMIN)).user


def write_config(*, email_linking):
    cfg = config.file_config()
    roles = [role["name"] for role in cfg.get("roles", []) if role.get("name")]
    if not roles:
        fail("the fixture config has no role for the mixed rule")
    auth = cfg.setdefault("auth", {})
    auth["oidc"] = {
        "email_linking": email_linking,
        "role_mapping": {
            "mode": "initial",
            "require_match": True,
            "rules": [
                {"claim": "groups", "value": "rollback-guests", "admit": True},
                {"claim": "groups", "value": "rollback-readers", "roles": [roles[0]], "admit": True},
            ],
        },
    }
    config.save_config(cfg)
    stored = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))["auth"]["oidc"]
    if stored.get("email_linking") is not email_linking or stored["role_mapping"]["mode"] != "initial":
        fail("config.json does not hold the fixture values")


def create_sso_duplicate():
    """An SSO account as JIT would create it; CI has no IdP to sign in with."""
    with session_scope() as session:
        begin_write(session)
        row = User(
            username=SSO_SOURCE,
            password_hash="!",
            auth_source="oidc",
            must_change_password=False,
            is_admin=False,
            password_set_via="unknown",
            mapping_mode_applied="initial",
        )
        session.add(row)
        session.flush()
        session.add(
            UserIdentity(
                user_id=row.id,
                issuer=ISSUER,
                subject="rollback-subject-1",
                email_at_link=None,
                last_login_at=datetime.now(UTC),
            )
        )
        session.flush()
        return row.id


def merge(target_id, source_id):
    listing = access.sso_link_candidates(admin_actor(), target_id)
    candidate = next((c for c in listing["candidates"] if c["id"] == source_id), None)
    if candidate is None:
        fail("the SSO duplicate is not a merge candidate")
    result = access.link_sso_merge(admin_actor(), target_id, source_id=source_id, confirm=candidate["confirm"])
    if result.get("removed") != SSO_SOURCE:
        fail("the merge did not remove the SSO duplicate")


def pending(target_id):
    preview = access.sso_link_preview(admin_actor(), target_id)
    if "pending" not in preview["actions"]:
        fail(f"pending link unavailable: {preview.get('pending_unavailable_reason')}")
    access.link_sso_pending(
        admin_actor(), target_id, email=PENDING_EMAIL, days=30, confirm=preview["confirm"]["pending"]
    )


def require_state(target_id, state):
    actual = access.sso_link_preview(admin_actor(), target_id)["sso_link"]["state"]
    if actual != state:
        fail(f"account {target_id} is in state {actual}, expected {state}")


def main():
    merge_target = user_id(MERGE_TARGET)
    pending_target = user_id(PENDING_TARGET)
    write_config(email_linking=True)
    merge(merge_target, create_sso_duplicate())
    pending(pending_target)
    # Pending rows stay in the database while the flag is off (spec 11.4).
    write_config(email_linking=False)
    require_state(merge_target, "linked")
    require_state(pending_target, "pending")
    log("merged account, pending link and 1.7 config written")


if __name__ == "__main__":
    main()
