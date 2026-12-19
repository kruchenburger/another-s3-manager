"""Seed release-specific state for the CI rollback check (ci.yml, build-check job).

Each release that adds stored state adds rows here, written through that
release's own Access API, so the job proves the previous release still starts
on the new state and still serves the accounts that existed before. An
intentional break uses the ROLLBACK_BASE override and a CHANGELOG entry
instead (AGENTS.md, "Versioning").

The script is piped into the current image on stdin and never copied into it:

    docker exec -i -e ROLLBACK_MERGE_TARGET=... asm-rollback python - < scripts/ci/rollback-fixture.py

It runs in its own Python process against the container's data directory; the
settings go through the real `asm config` commands. The job creates the plain local accounts (and their tokens) over
HTTP first; this script adds only what needs the Access API.

1.7.0 rows:
- a config with mode "initial", one admit-only rule and one mixed rule
  (roles + admit), finally written with email_linking false;
- an L1 merge: an SSO account with a real identity of the current issuer is
  merged into the local account ROLLBACK_MERGE_TARGET, which keeps its PAT;
- an L2 pending link on the local account ROLLBACK_PENDING_TARGET, which keeps
  its password.

1.8.0 rows:
- one OAuth grant (oauth_grants, revision c180a001) for ROLLBACK_MERGE_TARGET,
  issued through the real flow (authorize, consent, code with PKCE) to the
  configured client adm_rollback; it survives the job's `asm db downgrade` to
  c180a001, and the job checks that. MCP OAuth is enabled for this process only
  (MCP_OAUTH_ENABLED); the server keeps it off;
- mcp_oauth with the configured client in the config. personal_tokens is "all":
  1.8.0 and later enforce it, so "admins" would refuse the member's PAT that the
  job uses to prove that tokens survive the rollback.

2.0.0 (app_config, revision c200a001): the settings above are stored in the database, and the
job changes them there (`asm config` with files from rollback-edit-config.py). The base starts
on the file that `asm config prepare-rollback` writes.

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
        "MCP_OAUTH_ENABLED": "true",
    }
)

import base64  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import secrets  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
from datetime import UTC, datetime  # noqa: E402
from pathlib import Path  # noqa: E402
from urllib.parse import parse_qs, urlsplit  # noqa: E402

from sqlalchemy import select  # noqa: E402

from another_s3_manager import access, cli, config  # noqa: E402
from another_s3_manager.database import begin_write, session_scope  # noqa: E402
from another_s3_manager.models import User, UserIdentity  # noqa: E402

ISSUER = os.environ["OIDC_ISSUER"]
ADMIN = os.environ.get("ROLLBACK_ADMIN", "admin")
MERGE_TARGET = os.environ["ROLLBACK_MERGE_TARGET"]
PENDING_TARGET = os.environ["ROLLBACK_PENDING_TARGET"]
SSO_SOURCE = os.environ.get("ROLLBACK_SSO_SOURCE", "rollback-sso-duplicate")
PENDING_EMAIL = os.environ.get("ROLLBACK_PENDING_EMAIL", "rollback-pending@example.test")
OAUTH_CLIENT = "adm_rollback"
OAUTH_REDIRECT = "http://127.0.0.1/callback"
MCP_OAUTH = {
    "personal_tokens": "all",
    "clients": [{"id": OAUTH_CLIENT, "name": "Rollback check", "redirect_uris": [OAUTH_REDIRECT]}],
}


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


def asm(*arguments):
    if cli.main([str(argument) for argument in arguments]) != 0:
        fail(f"asm {arguments[0]} {arguments[1]} failed")


def stored_settings(directory):
    """The complete stored settings, as the operator's export holds them."""
    output = Path(directory) / f"{secrets.token_hex(8)}.json"
    asm("config", "export", "--output", output, "--include-secrets", "--yes")
    return json.loads(output.read_text(encoding="utf-8"))


def write_config(directory, *, email_linking):
    cfg = stored_settings(directory)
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
    cfg["mcp_oauth"] = MCP_OAUTH
    changed = Path(directory) / "settings.json"
    changed.write_text(json.dumps(cfg), encoding="utf-8")
    asm("config", "apply", "--from", changed, "--force", "--yes")
    stored = stored_settings(directory)
    oidc = stored["auth"]["oidc"]
    if oidc.get("email_linking") is not email_linking or oidc["role_mapping"]["mode"] != "initial":
        fail("the stored configuration does not hold the fixture values")
    if stored.get("mcp_oauth") != MCP_OAUTH:
        fail("the stored configuration does not hold the personal-token policy and the OAuth client")


def create_oauth_grant(owner_id):
    """A connected MCP app, issued by 1.8.0's own flow; the database keeps only a refresh-token hash."""
    owner = access.principal_for(owner_id)
    session = access.issue_session(owner, method="oidc", lifetime_minutes=5)
    actor = access.authenticate_session(session).to_user_dict()
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    start = access.start_authorization(
        [
            ("response_type", "code"),
            ("client_id", OAUTH_CLIENT),
            ("redirect_uri", OAUTH_REDIRECT),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
            ("resource", os.environ["PUBLIC_URL"] + "/mcp"),
        ],
        "127.0.0.1",
    )
    redirect = access.decide_authorization(actor, start.request_id, start.binding, approve=True, allow_write=False)
    code = parse_qs(urlsplit(redirect).query)["code"][0]
    tokens = access.exchange_token(
        [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", OAUTH_CLIENT),
            ("redirect_uri", OAUTH_REDIRECT),
            ("code_verifier", verifier),
        ],
        "127.0.0.1",
    )
    if [app["client_name"] for app in access.list_connected_apps(actor)] != ["Rollback check"]:
        fail("the OAuth grant was not stored")
    if tokens.get("scope") != "mcp:read":
        fail("the OAuth grant has an unexpected scope")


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
    config.follow_recorded_authority()
    with tempfile.TemporaryDirectory() as directory:
        add_rows(directory)
    log("merged account, pending link, OAuth grant, 1.7 and 1.8 config written")


def add_rows(directory):
    merge_target = user_id(MERGE_TARGET)
    pending_target = user_id(PENDING_TARGET)
    write_config(directory, email_linking=True)
    merge(merge_target, create_sso_duplicate())
    pending(pending_target)
    # Pending rows stay in the database while the flag is off (spec 11.4).
    write_config(directory, email_linking=False)
    require_state(merge_target, "linked")
    require_state(pending_target, "pending")
    create_oauth_grant(merge_target)


if __name__ == "__main__":
    main()
