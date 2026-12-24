---
title: "Single sign-on (OIDC) for Another S3 Manager: Keycloak, Authentik, Google, Entra"
description: "Set up OpenID Connect single sign-on for Another S3 Manager: Keycloak first, then Authentik, with role mapping from ID-token claims and console recovery."
---

# Single sign-on (ASM 1.3.2)

## Keycloak (configure this first)

Use a dedicated OpenID Connect client. These examples use generic domains;
they do not change an existing deployment's infrastructure.

1. Set ASM's canonical `PUBLIC_URL=https://s3.example.com` (no trailing
   slash; a path only when ASM is
   [served under a prefix](path-prefix.md)). ASM derives the callback as
   `https://s3.example.com/api/auth/oidc/callback`, never from Host or
   X-Forwarded headers.
2. In the Keycloak realm, open its OpenID Endpoint Configuration. Copy the
   discovery document's `issuer` exactly, including the realm path and any
   trailing slash, into `OIDC_ISSUER`. For example,
   `https://identity.example.com/realms/storage`. ASM does not normalize it.
3. Create an OpenID Connect client `asm`: Client authentication **On**
   (confidential), Standard flow **On**, Implicit flow **Off**, Direct access
   grants **Off**. Set the exact callback above as the only Valid redirect URI;
   do not use a wildcard. Configure PKCE code challenge method **S256**.
   ASM uses authorization code flow and `client_secret_basic` at the token endpoint.
4. Create an assigned client scope `groups` with a Group Membership mapper:
   Token claim name `groups`, Add to ID token **On**, Full group path **On**.
   Request `openid profile groups`, plus `email` when you want ASM to store the
   verified address of new SSO accounts or to [pre-link](#migrating-existing-local-users)
   local accounts: the ID token must then carry `email` and a boolean
   `email_verified` (Keycloak's built-in `email` scope does both).
   A user in nested group `team/sub` then carries literal `/team/sub`.
   A flat mapper (Full group path **Off**) instead emits `data-team`.
   These are distinct values: configure separate ASM rules, never strip slashes.
   The smoke realm also ships a second flat mapper that emits `groups_flat`.
   The shipped fixture does not use it; to map on it instead, set
   `"groups_claim": "groups_flat"` and write the rules on `groups_flat`
   (see [Which claims a rule may use](#which-claims-a-rule-may-use)).
   UserInfo-only groups do not work: ASM 1.3.2 reads the
   ID token and has no UserInfo fallback.
5. Supply `OIDC_CLIENT_ID=asm` and the client secret through runtime
   `OIDC_CLIENT_SECRET` or `OIDC_CLIENT_SECRET_FILE`. The file wins, including
   when unreadable or empty (startup fails rather than falling back to env).
   Never store a client secret in the ASM settings, exports, logs or public examples.

The policy is part of the ASM settings, under `auth`. The admin pages show it but
can't change it, and neither can `/api/config`. Export the settings, add the block and apply them with
[`asm config`](configuration.md#with-asm-config), or add it to the
[managed file](configuration.md#managed-file).

Merge this policy with your existing S3 roles; `reader` must name an actual role
with an appropriate bucket allow-list. The configuration does not create S3
read-only credentials: enforce object-write restrictions in the storage policy.

```json
{
  "auth": {
    "local_login": "all",
    "oidc": {
      "display_name": "Company SSO",
      "scopes": ["openid", "profile", "groups"],
      "username_claim": "preferred_username",
      "groups_claim": "groups",
      "session_max_minutes": 180,
      "role_mapping": {
        "mode": "sync",
        "require_match": true,
        "rules": [
          { "claim": "groups", "value": "/s3-admins", "admin": true },
          { "claim": "groups", "value": "/team/sub", "roles": ["reader"] },
          { "claim": "groups", "value": "data-team", "roles": ["reader"] }
        ]
      }
    }
  }
}
```

Choose the rules for your actual ID-token claim shape; a flat `groups` mapper
needs `s3-admins` instead of `/s3-admins` for its explicit admin rule. Matching
is exact and case-sensitive. Rules union their existing roles, and only an
explicit `admin: true` grants administrator status. A rule granting only missing
roles does not qualify, unless it also says `admit: true` (below).

### Sign in without access: `admit`

A rule with `admit: true` lets a matching user sign in even when no rule grants
a role or admin. Use it to let people in first and grant buckets by hand later:

```json
"rules": [
  { "claim": "groups", "value": "/staff", "admit": true },
  { "claim": "groups", "value": "/team/sub", "roles": ["reader"], "admit": true }
]
```

- The first rule is admit-only: a `/staff` member signs in with no roles and sees
  "No access yet. Ask an administrator to grant you access."
- The second rule is mixed: it grants `reader` as before; `admit` only adds
  eligibility, so the login still qualifies if `reader` is later deleted.
- `admit` must be a boolean. It follows the same `email_verified` gating as any
  rule on `email` or `hd`, and matched rules still combine: the union of the
  existing roles they name, admin from any of them, admitted from any of them.
- `initial` mode: a new account that matched only admit rules gets no roles; an
  existing account keeps what it has. `sync` mode: an admit-only result clears
  roles and admin and the login is accepted.
- Use `admit`, not a role with
  [No buckets](users-roles-permissions.md#give-someone-one-bucket), to mean "no access
  yet": whoever gives that role buckets later gives them to everyone who has it.
- Deleting a role never deletes an admit rule, even one that loses its last role.

### Which claims a rule may use

A rule may only name a claim the identity provider controls, so that a user
cannot grant themselves access by editing their own profile. The allowed claims
are:

- `sub`;
- `email` and `hd` (both only with `email_verified: true` in the ID token);
- `groups` and `roles`;
- `realm_access.roles` and `resource_access.<client>.roles` (Keycloak role claims);
- exactly the claim named in `auth.oidc.groups_claim`.

`groups_claim` (default `groups`) is how you allow a custom group claim, for
example `"groups_claim": "groups_flat"` for the smoke realm's flat mapper or
`"groups_claim": "cognito:groups"` for Amazon Cognito; then write the rules on
that same claim. It does not rewrite rule claim paths. `groups_claim` cannot
name a user-editable standard claim (`name`, `given_name`, `family_name`,
`nickname`, `preferred_username`, `profile`, `picture`, `website`, `email`,
`phone_number`, `address`, …) or Entra's mutable `upn` / `unique_name`.

Any other claim, such as `preferred_username`, `name` or a custom attribute like
`department`, is refused. `asm config apply` then changes nothing; a managed file
with such a rule [is not used](configuration.md#managed-file) until you fix it. The
error names the rule by its zero-based position, for example
`auth.oidc.role_mapping.rules[2]: claim 'department' is not allowed`.
`username_claim` only names new accounts and is not an access rule.

### Mapping, freshness and sessions

`sync` is the default: accepted logins replace roles/admin from current rules.
`initial` grants only at account creation and permits later manual grants.
Both modes re-evaluate eligibility on every login; `require_match` must be
`true`. There is no background synchronization or IdP admin credential in ASM.

Applied-sync authorization expires exactly seven days after the last
accepted SSO login, including PATs, downloads and destructive retries. The
boundary itself is denied; a NULL deadline fails closed. There is no
`authz_max_days` override. PAT use, failed login, config save and Enable never
renew freshness. Initial accounts' PATs remain locally controlled by grants,
disable and revocation. Initial denial preserves manual grants/admin/default
role, bumps the session epoch and refuses login without freshness renewal.

The owner confirmed this transition policy on 2026-11-13. Changing global
configuration alone changes no account's applied mode, epoch, grants or deadline;
existing sessions are untouched until a login outcome changes account state.

| Event                                                    | sync → initial                                                                                                                       | initial → sync                                                                                                                                                    |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Existing session before another callback                 | Remains applied-sync; prior seven-day deadline enforced, expired/NULL denied.                                                        | Remains applied-initial; ordinary expiry/epoch/status checks.                                                                                                     |
| Existing PAT before another callback                     | Prior sync deadline remains; config cannot revive an expired PAT.                                                                    | Local disable/revoke/grant controls; no new freshness denial.                                                                                                     |
| Accepted callback                                        | Preserve current grants/admin; apply initial and clear deadline. Other epoch-valid credentials now follow initial.                   | Replace grants/admin, reconcile default role; apply sync with now + exactly seven days. Other epoch-valid credentials use that deadline.                          |
| Mapping-denied callback                                  | Preserve grants/admin/default role; epoch +1, no login/renewal; applied-sync and old deadline remain. PAT still obeys that deadline. | Clear grants/admin/default role, expire stored deadline; epoch +1, no login; applied-initial remains. PAT stays locally controlled but has no cleared privileges. |
| Disabled callback, including Disable before final commit | No callback mutation or new session; Disable's own epoch change stands. Enable does not renew or apply a mode.                       | Same; unrevoked PATs restored by Enable still use the unchanged applied mode.                                                                                     |

In unchanged modes, sync denial clears managed privileges and expires the
deadline; initial denial preserves manual privileges. Both bump epoch, refuse
login and leave applied mode unchanged. A successful login is the only event
that changes applied mode.

Session lifetime is a strict integer 1–10080 minutes, effective default
180. `session_max_minutes: null` inherits `JWT_ACCESS_TOKEN_EXPIRE_MINUTES`,
validated against the same range; invalid inheritance fails validation. Settings
are validated at startup and on every change. SSO settings are read-only on the admin
pages; derived runtime fields and secrets are not stored policy.

Production requires HTTPS and Secure cookies. `COOKIE_SECURE=false` with HTTPS
`PUBLIC_URL` is invalid. Development HTTP requires `OIDC_ALLOW_INSECURE_HTTP=true`
and `COOKIE_SECURE=false`; ASM logs a startup warning while the flag is on, and an
`http://` IdP origin is accepted only when that exact origin is also listed in
`OIDC_ALLOWED_PRIVATE_ORIGINS`. Never set the flag in production: the code, the
client secret and the ID token would travel in cleartext. HTTP permission grants
no private-network access by itself.
Private IdPs also require every used private endpoint origin, including
initial discovery, in `OIDC_ALLOWED_PRIVATE_ORIGINS` (comma-separated exact
scheme/host/effective-port origins, empty by default). No paths or wildcards.
All DNS answers and the connected peer are checked; TLS/SNI verification,
no redirects/proxy environment, 5-second timeout and streamed 1 MiB limit apply
to discovery, refresh, JWKS and token exchange. Adjacent origins gain nothing.

Discovery outages make SSO unavailable without changing local-login policy.
The client secret is read when ASM exchanges a code, so rotating the mounted
secret file (a Kubernetes Secret update, a replaced Docker secret) takes effect
on the next login without a restart; replace the file atomically. An unreadable
secret file refuses SSO logins only: local login and the login page keep working.

`GET /api/auth/oidc/login` needs no authentication and writes nothing on the
server: the state, nonce and PKCE verifier travel in a signed, 10-minute
transaction cookie (at most three per browser). ASM records a state only when a
callback uses it, so each one is accepted once, even across restarts, and
anonymous starts can't fill a shared table and lock everyone out of SSO. ASM has
no per-IP rate limit: put `/api/auth/oidc/login`, the callback and `/api/login`
behind your reverse proxy's rate limit.

Rules on identity claims are only as trustworthy as the IdP that asserts them.
A rule on `email` (like one on `hd`) qualifies only when the ID token carries
`email_verified: true`; ASM also builds a JIT username from `email` only when it
is verified. Rules on any claim outside the allowlist above, including
`preferred_username` (many IdPs let users choose or change it), are rejected
when the configuration is loaded or saved. Use a group or app-role claim for
access instead.
Reverse proxies must redact `code`, `state`, `token`, `id_token_hint`,
`client_secret`, `code_verifier`, `refresh_token`, the `Authorization` header
and cookies. The same names cover MCP app sign-in (`/oauth/*`); its request ID
travels in the URL fragment, which never reaches the proxy. Application
redaction does not sanitize browser traces; do not collect authentication traces,
videos, screenshots, raw network logs or HTML reports for OIDC smoke.

### Local recovery and account lifecycle

`LOCAL_LOGIN` overrides `auth.local_login`: `all` (default), `admins` (local
administrators only) or `off`. Off hides local login and never automatically
falls back; off without configured OIDC is a startup error. For recovery,
explicitly set `LOCAL_LOGIN=admins` and restart ASM, then use its console CLI:

```bash
# Run inside the ASM container, or use uv run python -m ... in source mode.
python -m another_s3_manager.reset_admin_password --enable USER --yes
python -m another_s3_manager.reset_admin_password --local USER --yes
```

`--enable USER` is standalone: no password, reset, source change, epoch bump or
freshness renewal. `--local USER [PASSWORD]` validates a usable password, then
atomically writes local source/hash/CLI provenance, clears applied mode/deadline
and increments epoch, preserving disabled and grants. It revokes the account's
[personal MCP tokens](mcp.md#passwords-and-personal-tokens). Enabling is separate.
Prefer the interactive password prompt; positional passwords are visible in
process arguments. `--enable` and `--local` are mutually exclusive; repeated
target flags are usage errors. Named users must exist and are never created.

Legacy `[PASSWORD] [--yes]` resets/recreates built-in local `admin`; an OIDC admin
requires explicit `--local`. Interactive execution asks for confirmation unless
`--yes`, then prompts for and confirms a missing password. Non-TTY requires
`--yes` and an explicit password for reset/local (otherwise exit 2); Enable needs
no password. Missing target, abort, mismatch or validation failure exits 1 and
mutates nothing. Invalid/repeated flag grammar exits 2. With unreadable recovery
config, the fallback policy is minimum 8 characters, one uppercase, lowercase and
digit, and zero required special characters. A callback after console local
recovery cannot restore OIDC source or grants.

Sign-in needs usable settings. While a [managed file](configuration.md#managed-file)
is missing or invalid, ASM refuses sign-in, including local break-glass, with a 503.
A console reset does not lift that refusal: fix the file first.

Disable prevents SSO login/JIT recreation and invalidates sessions; Enable does
not revive old web sessions or renew freshness. Delete allows JIT recreation
when the IdP still qualifies. Identities are `(issuer, subject)`. ASM never links
an account by email or name on its own and users cannot link themselves; an
administrator links, unlinks and removes links
([Migrating existing local users](#migrating-existing-local-users)). Changing issuer requires isolated
new identities, reviewed re-grants and disabling old accounts, or postponing a
migration requiring linkage until a supported tool exists. Do not edit identity
rows with raw SQL.

Deprovisioning has limits:

- Presigned URLs created before Disable, IdP removal or freshness expiry keep
  working until they expire (up to `PRESIGNED_URL_MAX_TTL`, 7 days by default).
  Lower that limit if links must die with the account.
- MCP tokens of `initial`-mode accounts have no SSO freshness bound: removing the
  user in the IdP never reaches them. Disable the ASM account as well.
- `POST /api/login` and `POST /api/logout` refuse cross-site requests (403
  `CROSS_SITE_REQUEST`; see README "Authentication" for the rule). A client that
  sends none of `Sec-Fetch-Site`, `Origin` and `Referer` (curl, scripts) is not a
  browser form post and is accepted.

With Secure cookies (`COOKIE_SECURE=true`, the default, required for HTTPS) the
session cookie is `__Host-access_token` and the login transaction cookies also
carry the `__Host-` prefix, so a sibling subdomain cannot plant or overwrite
them. Upgrading from 1.3.1 signs everyone out once: the old `access_token`
cookie is no longer accepted. Browsers refuse `__Host-` cookies without Secure,
so a plain-HTTP setup (`COOKIE_SECURE=false`) keeps unprefixed names and lacks
this protection; ASM logs a startup warning. Use plain HTTP only for local
development or a trusted network.

One browser cookie jar has one active ASM account; the last callback Set-Cookie
wins. Cross-tab invalidation replaces account/cache state and refreshes
authoritative me/CSRF before actions. Use separate browser profiles/private
sessions to compare users. Logout clears ASM's cookie only: it does not end
the IdP session or revoke a copied ASM cookie. Visiting SSO again may silently
sign the same IdP user in. To smoke the second user, use an isolated browser
session or explicitly sign out at the IdP first.

### Migrating existing local users

ASM finds an SSO account by the ID token's `(issuer, subject)`, never by
username or email. A local account `kits` and the IdP user
`kits@example.com` therefore share nothing: the first SSO sign-in creates a
new account next to the local one. Usernames that are not emails can never
line up, and ASM does not link email-like usernames automatically either. An
administrator links them in **Admin Console → Users → user → Link SSO
identity**, in one of two ways.

| Local username | IdP email             | Admin? | How to link                                           |
| -------------- | --------------------- | ------ | ----------------------------------------------------- |
| `kits`         | `kits@example.com`    | no     | Pre-link before the first SSO sign-in                 |
| `ma`           | `ma@example.com`      | no     | Already signed in with SSO as `ma-example-com`: merge |
| `elena_em`     | `elena.m@example.com` | yes    | Let her sign in with SSO once, then merge             |

**Existing SSO account (merge).** Use it when the person has already signed in
with SSO and got a duplicate account. Pick the duplicate from the list; check
its subject (the Keycloak user id, for example) in your identity provider
first, because a username alone does not prove who owns it. In one step:

- the duplicate is deleted; its roles are not transferred and its MCP tokens
  are revoked;
- the local account signs in with SSO only: its password is removed and its
  web sessions end;
- the local account keeps its MCP tokens, unless a password change was pending,
  in which case they are revoked;
- in `initial` mode its roles stay; in `sync` mode access comes from the role
  mapping at its next SSO sign-in, and until then its tokens do not work.

Merging into an administrator asks you to type the duplicate's username. The
last enabled local administrator can never be linked, and a disabled duplicate
must be enabled before it can be merged.

**Wait for first SSO sign-in (pre-link).** Use it before the person's first SSO
sign-in. It needs [`email_linking`](#email_linking) and works for
non-administrators only; link administrators by merging. Enter the email the
IdP will report and a waiting period (1, 7, 14 or 30 days, or any whole number
up to 180). The account stays local and keeps its password until the first SSO
sign-in with that **verified** email lands in it; from then on it is an SSO
account as after a merge. MCP tokens that exist at that moment are kept (or
revoked if a password change is pending then). A pending link never matches
`preferred_username`, `upn` or an unverified email.

A pending link ends without effect when:

- it expires: the next sign-in creates a new SSO account and the link is
  dropped;
- the account's password is changed or reset, `--local` recovery runs, or the
  account is disabled: the user list shows "Cancelled by a password change or
  account change", and the next sign-in creates a new SSO account;
- the account becomes an administrator, or `OIDC_ISSUER` changes.

ASM refuses a pre-link for an email another pending link or a stored SSO
identity already uses, but it knows the emails only of SSO accounts created
from 1.7.0. If the person may already have signed in with SSO, look for the
duplicate and merge instead.

A rollout that keeps everyone's grants and tokens:

1. Turn on `email_linking` if your IdP qualifies.
2. Pre-link every non-admin local account to its IdP email.
3. Ask administrators to sign in with SSO once, then merge their duplicates.
4. Turn `email_linking` off again when nobody is waiting.

### Unlink and remove

The same drawer shows the account's sign-in state and the one action it allows:

- **Unlink SSO** (linked accounts): you set a temporary password, the account
  becomes local and must change it at the next sign-in, the SSO identity is
  removed and **all** its MCP tokens are revoked. The next SSO sign-in of that
  person creates a new account unless you link it again. ASM refuses when the
  local-login policy would not let the account sign in (`LOCAL_LOGIN=off`, or
  `admins` for a non-admin); change the policy first or use console recovery.
  A disabled account can be unlinked and stays disabled.
- **Cancel pending link**: drops a pending, expired or cancelled link. The
  account is unchanged.
- **Remove SSO link** (an identity left behind by console `--local` recovery,
  which blocks SSO sign-in for that account): drops it and keeps the password,
  tokens and every other field. The person's next SSO sign-in creates a new
  account.

### MCP apps

With [`mcp_oauth.enabled`](mcp.md#sign-in-through-asm-oauth), people connect
MCP apps by signing in through SSO instead of pasting a personal token. The
connection follows the account: what ends a web sign-in ends the app.

- **Disable** ends every connected app of the account at its next request.
  Enabling the account again does not bring them back.
- **Unlink SSO** and linking end every connected app (both end all sessions).
- **`LOCAL_LOGIN` tightened** ends apps that were approved after a password
  sign-in, once the account may no longer sign in with a password. Apps
  approved through SSO keep working.
- **SSO access expiry** (`sync` mapping, 7 days after the last SSO sign-in)
  ends the account's apps too. A connection lasts at most `grant_days`, so a
  person removed from the IdP keeps MCP access for at most `grant_days` plus
  `recent_sign_in_minutes` (7 days and 15 minutes by default). Disable the
  account to cut it at once.
- **IdP outage.** Connected apps keep working: refreshing a connection never
  calls the IdP. New connections need a recent sign-in, so only accounts allowed
  a password can connect, such as the break-glass admin under
  `LOCAL_LOGIN=admins`.
- `personal_tokens: admins` limits the personal tokens that bypass the IdP to
  admins: [Limit who may use personal tokens](mcp.md#limit-who-may-use-personal-tokens).

### `email_linking`

Pre-linking is off until the operator turns it on:

```bash
printf 'true' | docker compose exec -T app \
  asm config set /auth/oidc/email_linking --value-json - --yes
```

In a managed file, set `"email_linking": true` under `auth.oidc`.

With it you state that your IdP verifies email addresses and that a user
cannot get a verified address they do not own. Check, for your IdP:

- an email change is verified again before `email_verified` is true;
- self-registration cannot claim someone else's address;
- federated or social logins cannot bring in an address marked verified;
- an address of a departed user is not handed to someone else while a link
  waits;
- addresses are case-insensitive: ASM lowercases them and matches ASCII
  addresses only (an address with non-ASCII characters never matches and is
  refused as input).

Do not enable it with Microsoft Entra ID: its `email` claim is a directory
attribute, not an address the user proved they own. With Google Workspace, pre-link only addresses in your own domain.

A save on the admin pages or through the API keeps the value, and one that tries to
change it is refused. Turning it off (`false`) keeps
pending links but never consumes them; turning it back on revives those that
have not expired and whose account had no password change, reset, recovery or
disable in between. The same holds when you return to an earlier issuer.

### Upgrade and recovery

[Back up](database.md#backups) before an upgrade. To return to an older release, see
[Going back](database.md#going-back). `c131a001` is the oldest schema a downgrade
reaches. For a release before it, recovery is a forward-fix, or restoration of a
consistent pre-release backup including config, explicitly losing subsequent changes.
Older code cannot enforce new controls even if it starts.

### Rolling back to 1.6

First do what [Going back to 1.7.x](database.md#to-17x) says: it writes a
`config.json` and moves the schema to the one 1.6 uses. Pending links and merged
accounts stay in the same tables. On 1.6 a pending link never matches a sign-in, and linked accounts
work as SSO accounts created by 1.6 do. The configuration is the only
incompatibility, because 1.6 refuses `admit` and `email_linking`. Transform the file
before starting 1.6:

1. delete admit-only rules entirely;
2. remove `admit` from mixed rules, which keep their roles and admin;
3. delete `email_linking`, whatever its value.

This stdlib script does exactly that (run it with ASM stopped):

```python
"""Make the prepared config.json acceptable to ASM 1.6: python3 this.py path/to/config.json"""

import json
import os
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    config = json.load(f)
oidc = config.get("auth", {}).get("oidc", {})
# 3. 1.6 refuses email_linking whatever its value.
oidc.pop("email_linking", None)
mapping = oidc.get("role_mapping", {})
if "rules" in mapping:
    kept = []
    for rule in mapping["rules"]:
        admit = rule.pop("admit", False)
        # 1. An admit-only rule has no 1.6 equivalent: delete it.
        if admit and not rule.get("admin") and not rule.get("roles"):
            continue
        # 2. A mixed rule keeps its roles and admin, without admit.
        kept.append(rule)
    mapping["rules"] = kept
temporary = path + ".tmp"
with open(temporary, "w", encoding="utf-8") as f:
    json.dump(config, f, indent=2, ensure_ascii=False)
os.replace(temporary, path)
```

ASM releases only from `main`; there are no backport releases of older lines.

### Troubleshooting

- "Single sign-on is misconfigured. Ask your administrator to check the SSO client
  secret." means the IdP token endpoint rejected ASM's client credentials
  (`invalid_client` or HTTP 401), usually a secret rotated only at the IdP: update
  `OIDC_CLIENT_SECRET` or `OIDC_CLIENT_SECRET_FILE`. The log shows
  `category=client_rejected`; local sign-in stays available per policy.

## Authentik

1. Use an isolated instance/tenant (brand). Create an OAuth2/OpenID Provider and
   an Application with slug `asm` assigned to that provider. Use the normal
   authentication flow and an authenticated authorization flow; the fixture uses
   implicit consent. This does not bypass authentication.
2. Select a confidential client, authorization code grant, exact ASM callback and
   an **RSA signing certificate (RS256)**. Without Signing Key, Authentik issues
   symmetric tokens that ASM rejects. ASM sends PKCE S256 and client_secret_basic;
   do not enable password or implicit grants for ASM.
3. Attach an OAuth2 Scope Mapping with Scope name `groups` and expression
   `return {"groups": list(request.user.ak_groups.values_list("name", flat=True))}`.
   Attach the `openid` scope mapping and a profile mapping for `preferred_username`
   as well. Enable **Include
   claims in id_token**; request `openid profile groups`. UserInfo alone is
   insufficient.
4. Assign the users to `s3-admins` or `data-team`; use literal `groups` rules for
   `s3-admins` (explicit admin) and `data-team` (`reader`). These are flat names.
   The fixture also creates parent `team`/child `sub`; it does not rewrite those
   names into Keycloak's `/team/sub`.
5. Copy the application's exact discovery issuer into `OIDC_ISSUER`. The
   fixture uses per-provider issuer
   `http://authentik.sso.test:9002/application/o/asm/`, including its trailing
   slash. Supply client secret through runtime env/file, as for Keycloak.

The blueprint is JSON (a YAML subset), using `state: created` so manual edits
survive reruns. The seeder substitutes runtime passwords/client secret and the
generated signing certificate identifier before native blueprint import. No
private key is tracked. Built-in `akadmin` and system users are separate from
the two demo users.

## Google (recipe only)

Create a Web application OAuth client, configure consent/test-user access and
register the exact ASM callback. Use the published issuer and confidential
client secret; request `openid profile email`. Google does not supply fixture
group claims. A literal `hd` rule can grant an existing ASM role, but also
requires boolean `email_verified: true`; absent/false/string verification does
not qualify. There is no `allowed_email_domains` setting. A login hint is not
authorization. Review actual ID-token claims and explicit admin rules.

## Microsoft Entra ID (recipe only)

Register a single-tenant Web application with exact callback and secret. Copy
the tenant-specific v2 discovery issuer exactly; request `openid profile email`.
Configure ID-token groups and use literal group object IDs in ASM rules. Groups
overage is treated as no groups; ASM does not call Graph. Use group filtering or
application roles emitted in `roles` with rules naming that claim. An independent
effective app-role rule may qualify during overage. Never grant admin merely by
matching a display name/email.

Release real-provider smoke covers Keycloak and Authentik only. Google/Entra
recipes are not runtime verification claims. There is no UserInfo merge, no
automatic or self-service linking and no RP logout.

## Isolated, no-build release smoke

This is local-only development tooling, never a production deployment.
Reserve several GiB of Docker RAM (start with at least 4 GiB available), image/DB
disk space and time for two IdPs to initialize. These are planning allowances,
not measured limits; observe actual usage. Existing MinIO seeding uploads over
10,000 tiny pagination/virtualization objects. Avoid heavy concurrent local work.
Offline tests do not prove that the stand has booted or login works.

### Pins and provider formats

Selected against official sources on 2026-11-14; no image pulls/startup are implied:

| Component                   | Pin and official reference                                                                                                                                                                                                                             |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Keycloak                    | `quay.io/keycloak/keycloak:26.8.2` — [release](https://github.com/keycloak/keycloak/releases/tag/26.8.2); dev H2 persists in its own volume.                                                                                                           |
| Authentik server and worker | `ghcr.io/goauthentik/server:2026.8.5` — [release](https://github.com/goauthentik/authentik/releases/tag/version%2F2026.8.5), [versioned Compose](https://github.com/goauthentik/authentik/blob/version/2026.8.5/lifecycle/container/compose.yml).      |
| PostgreSQL                  | `postgres:16.16-alpine3.23` — same major as the versioned Authentik Compose, exact tag from the [official image manifest](https://github.com/docker-library/official-images/blob/master/library/postgres).                                             |
| ASM, seed, volume init      | Required `ASM_SMOKE_IMAGE`, the manager's tested remote-built OIDC image. No latest default or invented APP_VERSION.                                                                                                                                   |
| MinIO and client            | Unchanged digest pins from the [existing overlay](https://github.com/kruchenburger/another-s3-manager/blob/main/docker/docker-compose.minio.yml) and [seeder](https://github.com/kruchenburger/another-s3-manager/blob/main/scripts/ci/seed-minio.sh). |

Authentik's versioned Compose requires PostgreSQL, server and worker, without
Redis. This OIDC stand needs no Docker socket/outpost. Source contracts:
[bootstrap env](https://docs.goauthentik.io/install-config/automated-install/),
[create-only blueprint entries](https://docs.goauthentik.io/customize/blueprints/v1/structure/),
[Keycloak native import](https://www.keycloak.org/server/importExport).
Pins/native formats are source-checked. On 2026-12-08, Keycloak 26.8.2 and
Authentik 2026.8.5 login, mapping, logout, cookies, break-glass and secret
rotation were exercised with Playwright, with ASM run from source over HTTPS.
Image mode was not exercised.

### Canonical names, ports and data

Add these local DNS/hosts entries on the browser/source-ASM host, through your
OS's hosts editor. Docker aliases supply the same names internally:

```text
127.0.0.1 keycloak.sso.test authentik.sso.test minio
```

| Component               | Canonical URL                                        |
| ----------------------- | ---------------------------------------------------- |
| Keycloak                | `http://keycloak.sso.test:8180/realms/asm-smoke`     |
| Authentik               | `http://authentik.sso.test:9002/application/o/asm/`  |
| Image ASM               | `http://localhost:8080`                              |
| Source ASM through Vite | `http://localhost:5173`                              |
| MinIO                   | `http://minio:9000`; console `http://localhost:9001` |

Each IdP listens on the same port inside its container as on the host. Container
localhost is not host localhost. There is no issuer/response rewriting or token
endpoint override. Clients permit exactly the two development callbacks at ASM
8080/5173; production should register only its needed callback. Dev HTTP and
private-origin admission are separate: the overlay explicitly allows only
`http://keycloak.sso.test:8180,http://authentik.sso.test:9002`.

All published ports are loopback-only; unused dependency ports stay unexposed.
Require Compose >=2.24.4 for `ports: !override`, which replaces inherited
MinIO wildcard bindings. Appending loopback ports would leave those originals.
See the [official merge contract](https://docs.docker.com/reference/compose-file/merge/#replace-value).

Compose only the MinIO overlay and new SSO overlay with `--project-directory .`.
Never include ordinary `docker-compose.yml` (it inherits build, ordinary `.env`,
container name and `./data`). The new overlay defines a complete image-based ASM,
overrides the MinIO container name and uses the dedicated `asm-sso-smoke` project.
Stop conflicting stands on these reserved ports first.

ASM data volumes are `asm-sso-smoke-keycloak-data` and
`asm-sso-smoke-authentik-data`, selected by `SSO_PROVIDER`. IdP and MinIO data
are independently persisted. Selecting an issuer is not identity migration.
The read-only fixture config supplies `reader`/`admin` MinIO roles for
`e2e-test`, using public MinIO demo credentials; reader disables deletion, not
S3 writes generally. For real read-only storage use restricted S3 credentials.
The stand runs in [managed mode](configuration.md#managed-file), so ASM follows
external edits; recreate app after
atomic replacement of a bind-mounted config file (otherwise an old inode may
remain mounted). Never overwrite owner config or mount ordinary `./data`.

### Offline checks

The manager supplies `docker/sso/.env.example` with unusable, public offline
placeholders. If absent, tests/checker explicitly skip dependent checks and those
gates remain pending. Never start/pull with that example. No ordinary `.env` is
required:

```bash
uv run pytest -o addopts= tests/test_sso_smoke_fixtures.py
docker compose --project-directory . --env-file docker/sso/.env.example -f docker/docker-compose.minio.yml -f docker/docker-compose.sso.yml --profile sso-smoke config --quiet
uv run python scripts/smoke/check-sso.py --check-compose-bindings
```

The checker verifies Compose version and captures that exact merged
`config --format json` invocation in memory. Missing/empty/wildcard published
host_ip is rejected for every service, including inherited MinIO ports. Output
is pass/fail and component/port identifiers only, never rendered env/secrets.
Syntax, safe bindings, full readiness and accepted flows are separate evidence.

### Image mode: owner commands

First export the manager-supplied tested `ASM_SMOKE_IMAGE` reference. It must
contain the OIDC code; do not substitute an unrelated image. Health/app-info must
show the actual version under test; the fixture does not override APP_VERSION.

```bash
# Once: refuses existing runtime file, generates secrets without printing them.
uv run python scripts/smoke/seed-sso.py --init-runtime --image "$ASM_SMOKE_IMAGE"
sso() {
  docker compose --project-directory . --env-file data/sso/.env.local \
    -f docker/docker-compose.minio.yml -f docker/docker-compose.sso.yml \
    --profile sso-smoke "$@"
}
sso pull
sso up -d --no-build
uv run python scripts/smoke/check-sso.py --confirm-local-smoke

# SSO_PROVIDER=authentik: the selector updates provider AND canonical issuer.
uv run python scripts/smoke/seed-sso.py --select authentik --confirm-local-smoke
sso run --rm --no-deps sso-init-data
sso up -d --no-build --no-deps --force-recreate app
uv run python scripts/smoke/check-sso.py --confirm-local-smoke

# Restore the previous Keycloak-backed ASM database.
uv run python scripts/smoke/seed-sso.py --select keycloak --confirm-local-smoke
sso run --rm --no-deps sso-init-data
sso up -d --no-build --no-deps --force-recreate app

# Stop non-destructively; do not automate volume deletion.
sso stop
```

Fresh Authentik-first initialization accepts `--provider authentik`. Both IdPs
stay running while only app is recreated with its selected data. Avoid stale
exported SSO_PROVIDER/OIDC_ISSUER: shell variables override Compose env-file
values. Keep secrets in ignored `data/sso/.env.local`, owner-only POSIX mode;
on Windows explicitly restrict its ACL to your user. Keep the same secrets with
persistent volumes: bootstrap env does not reset an initialized provider.

All demo users use env-supplied public, local-only password `LocalSsoDemo1!`.
Never reuse it. Keycloak `smoke-bootstrap` password and Authentik bootstrap token
are generated and never printed. Authentik built-in `akadmin` uses the demo
password. No production credentials/private keys are tracked.

Keycloak imports the marked realm natively and skips an existing realm.
Authentik's supplemental seeder waits for bootstrap, supplies runtime values and
the generated certificate identifier to native blueprint import in memory.
Create-only entries preserve manual state. Reruns do not rotate subjects/clients,
reset passwords or restore manually removed group membership. Foreign/colliding
objects fail instead of being overwritten. Targets are fixed local fixture URLs;
runtime marker and `--confirm-local-smoke` are mandatory. This is development
provisioning, not ASM-72 background IdP synchronization.

### Source mode: no published OIDC image needed

Use preinstalled Python/Node dependencies; no image/frontend build. For a fresh
stand initialize below. Reusing provider volumes requires their original
runtime secrets; never regenerate over retained data. Source initialization sets
an intentionally unpullable image placeholder only to parse Compose. Selected
services never pull/use it.

```bash
uv run python scripts/smoke/seed-sso.py --init-runtime --source
# Define sso() as above; start ONLY these services, excluding app/init/seed.
sso pull keycloak authentik-db authentik authentik-worker minio minio-seed
sso up -d --no-build keycloak authentik-db authentik authentik-worker minio minio-seed
uv run python scripts/smoke/seed-sso.py --confirm-local-smoke

# Backend terminal (Bash), from repository root. Source only this generated
# plain KEY=value file, never a downloaded/provider-supplied shell file.
set -a
. data/sso/.env.local
set +a
export DATA_DIR="data/sso/native-$SSO_PROVIDER"
mkdir -p "$DATA_DIR"
if [ ! -f "$DATA_DIR/config.json" ]; then
  cp docker/sso/asm/config.json "$DATA_DIR/config.json"
fi
export S3_FILE_MANAGER_CONFIG="$DATA_DIR/config.json"
export JWT_SECRET_KEY="$SSO_JWT_SECRET" ADMIN_PASSWORD="$SSO_DEMO_PASSWORD"
export OIDC_CLIENT_ID=asm OIDC_CLIENT_SECRET="$SSO_CLIENT_SECRET"
export OIDC_ALLOW_INSECURE_HTTP=true COOKIE_SECURE=false UVICORN_HOST=127.0.0.1
export OIDC_ALLOWED_PRIVATE_ORIGINS=http://keycloak.sso.test:8180,http://authentik.sso.test:9002
export ASM_CONFIG_MODE=managed ASM_ALLOWED_STORAGE_ORIGINS=http://minio:9000
unset OIDC_CLIENT_SECRET_FILE
uv run python -m another_s3_manager.main

# Separate frontend terminal, from repository root:
cd frontend
npm run dev -- --host localhost

# Separate checking terminal, from repository root:
uv run python scripts/smoke/check-sso.py --source --confirm-local-smoke
```

Open canonical `http://localhost:5173`; Vite proxies API/callback and health to 8080. Native SQLite directories `data/sso/native-keycloak` and
`data/sso/native-authentik` are separate from ordinary app data and image-mode
volumes. The host `minio` alias makes the same fixture role endpoint work.
Source mode copies the fixture once into its isolated runtime directory, keeping
manual policy edits away from the tracked fixture. `ASM_CONFIG_MODE=managed` makes ASM
follow that copy.
The copy is never automatically overwritten; review explicit fixture updates.

For Authentik, stop only native backend, select provider in an unexported command
terminal, then re-source runtime env and repeat backend exports with the new
DATA_DIR. Leave Vite and IdPs running. To reuse image-mode runtime for source
mode, change only PUBLIC_URL to `http://localhost:5173`, keeping original secrets.
Stop native servers with Ctrl-C and Compose services with `sso stop`.

### Mapping mode and linking on the stand

The Keycloak realm seeds three users. `sso-admin` and `sso-reader` have
unverified addresses; `sso-verified` (`sso-verified@example.test`, group
`data-team`) is the one verified address, for pre-link smoke. The ASM fixture
requests the `email` scope and sets `"email_linking": true`, so pre-linking is
available on the stand. The readiness checker asks Keycloak for the ID token
it would issue to `sso-verified` and `sso-reader` and checks that it carries
`email` and a boolean `email_verified` (true and false). To see the claims
yourself, open Keycloak's admin console → Clients → `asm` → Client scopes →
Evaluate, pick the user and view the generated ID token.

The fixture runs `sync` mode. To run `initial` mode in image mode, add the
override file to the `sso()` function and recreate app; remove it again to go
back to `sync`. The ASM database is kept either way:

```bash
sso() {
  docker compose --project-directory . --env-file data/sso/.env.local \
    -f docker/docker-compose.minio.yml -f docker/docker-compose.sso.yml \
    -f docker/sso/compose.initial.yml --profile sso-smoke "$@"
}
sso up -d --no-build --no-deps --force-recreate app
```

In source mode, copy `docker/sso/asm/config.initial.json` (or `config.json`
for `sync`) over `$DATA_DIR/config.json`. To smoke the
disabled state of pre-linking, remove `email_linking` from that copy.

Keycloak imports the realm only into an empty volume. A stand created before
1.7.0 lacks `sso-verified` and the `email` scope: add them in the admin console
as above, or recreate the `keycloak-data` volume. Recreating it gives every
Keycloak user a new subject, so SSO accounts already in the ASM volume no longer
match; delete them in ASM or start from fresh ASM data as well.

### Readiness and acceptance

Runtime checker never starts containers. It checks healthy MinIO, both IdPs,
PostgreSQL and worker; completed seed/init; exact discovery issuer, client and
ID-token mapper setup, including Keycloak's `email`/`email_verified` claims; ASM API, frontend entry assets, matching health/app-info
versions, local-admin login/current-account and MinIO bucket/object access
through ASM (usable SQLite/storage). Source mode substitutes native ASM/Vite for
app/init/seed containers and checks IdP setup via admin APIs. HTTP is bounded;
failures name a component without logging tokens or bodies. Baseline readiness
expects local-login all and the original local admin password; intentional
owner policy/password changes may fail it during acceptance. Never reset those
changes just to make readiness green.

Release smoke checklist, on each provider:

- Log in as both users in isolated sessions. Check explicit admin vs reader
  visibility and current MinIO `e2e-test` access.
- Change group membership, log in again and observe sync replacement. In initial
  mode preserve a manually added grant but refuse a subsequently unmatched login.
- Check local-login all/admins/off rendering/recovery, Disable/Enable, no freshness
  renewal and Delete's JIT warning.
- Log out of ASM; retained IdP session is expected. Use an isolated session or IdP
  sign-out to test the other user.
- PAT's seven-day boundary is covered by existing controlled-clock Access tests;
  no need to wait a week or edit real timestamps.
- On Keycloak, once in `sync` and once in `initial` mode: merge an SSO duplicate
  into a local account with a token (the token keeps working in `initial` and
  waits for the next SSO sign-in in `sync`), and pre-link a local non-admin to
  `sso-verified@example.test`, then sign in as `sso-verified`. An unverified user
  creates a new account and leaves the pending link in place.

Record only observations. Missing component means incomplete stand, with
affected flows blocked; fixture tests are not IdP startup evidence. No
Google/Entra tenants or MCP OAuth clients are required. Full suites/builds and
fake-OP browser validation stay in remote CI. Release review, CI and accepted
smoke precede the owner's `v1.3.2` tag; ASM has no `-rc`.

[Users, roles and permissions](users-roles-permissions.md)
