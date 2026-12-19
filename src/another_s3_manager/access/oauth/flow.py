"""The OAuth protocol flows over the rules in this package: metadata, authorize, consent,
token, revocation and bearer use. Transport-free: adapters pass plain values in and map
`OAuthError` / `AuthenticationError` codes out (one table each).
"""

import base64
import hashlib
import hmac
import logging
import re
import secrets
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from another_s3_manager.access import users
from another_s3_manager.access.errors import AuthenticationError, OAuthError
from another_s3_manager.access.principal import BearerAuthentication, Principal

from . import clients, grants, limits, pending, redirects, tokens
from .settings import SCOPES, OAuthSettings, available, mcp_oauth_settings

logger = logging.getLogger("another_s3_manager.oauth")

_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43,128}")
_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")
MAX_STATE_BYTES = 512
RESOURCE_NAME = "Another S3 Manager"
_missing_resource_logged: set[str] = set()
_missing_resource_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Settings, logging and metrics
# ---------------------------------------------------------------------------


def _load() -> tuple[OAuthSettings, dict]:
    from another_s3_manager.config import load_config  # lazy: config imports Access

    config = load_config()
    return mcp_oauth_settings(config), config


def _require_available() -> tuple[OAuthSettings, dict]:
    settings, config = _load()
    if not available(settings, config):
        raise OAuthError("OAUTH_UNAVAILABLE", "Not found")
    return settings, config


def _now() -> datetime:
    return datetime.now(UTC)


def record(event: str, result: str, *, level=logging.INFO, **fields) -> None:
    """One line per event (spec 10) plus the counter; never codes, tokens, state or full URIs."""
    from another_s3_manager.metrics import mcp_oauth_events_total

    mcp_oauth_events_total.labels(event=event, result=result).inc()
    extra = {"event": event, "result": result}
    for key in ("client_kind", "client_host", "grant_id", "user_id", "is_admin", "amr", "reason"):
        if fields.get(key) is not None:
            extra[key] = fields[key]
    logger.log(level, "mcp_oauth %s %s", event, result, extra=extra)


def _client_fields(client_id: str | None, kind: str | None) -> dict:
    if not client_id or not kind:
        return {}
    return {"client_kind": kind, "client_host": clients.label_host(client_id, kind)}


# ---------------------------------------------------------------------------
# Discovery (spec 3.1). Every URL comes from PUBLIC_URL only (S15).
# ---------------------------------------------------------------------------


def protected_resource_metadata(suffix: str) -> dict:
    settings, _ = _require_available()
    if suffix not in {"", "/mcp", settings.public_path + "/mcp"}:
        raise OAuthError("OAUTH_UNAVAILABLE", "Not found")
    return {
        "resource": settings.resource,
        "authorization_servers": [settings.public_url],
        "scopes_supported": list(SCOPES),
        "bearer_methods_supported": ["header"],
        "resource_name": RESOURCE_NAME,
    }


def authorization_server_metadata(suffix: str) -> dict:
    settings, _ = _require_available()
    if suffix not in {"", settings.public_path}:
        raise OAuthError("OAUTH_UNAVAILABLE", "Not found")
    base = settings.public_url
    return {
        "issuer": base,
        "authorization_endpoint": base + "/oauth/authorize",
        "token_endpoint": base + "/oauth/token",
        "revocation_endpoint": base + "/oauth/revoke",
        "client_id_metadata_document_supported": settings.clients_allowed != "configured",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": True,
        "scopes_supported": list(SCOPES),
    }


def resource_metadata_url(config: dict) -> str | None:
    """The PRM URL for `WWW-Authenticate` when OAuth answers, else None (plain `Bearer`)."""
    settings = mcp_oauth_settings(config)
    if not available(settings, config):
        return None
    return settings.public_url + "/.well-known/oauth-protected-resource/mcp"


def root_paths(config: dict) -> tuple[str, ...]:
    """The host-root well-known paths a reverse proxy must route to ASM under a base path."""
    settings = mcp_oauth_settings(config)
    if not settings.enabled or not settings.public_path:
        return ()
    return (
        "/.well-known/oauth-authorization-server" + settings.public_path,
        "/.well-known/oauth-protected-resource" + settings.public_path + "/mcp",
    )


# ---------------------------------------------------------------------------
# Input helpers
# ---------------------------------------------------------------------------


def _single_values(pairs: Iterable[tuple[str, str]], error: Callable[[], OAuthError]) -> dict:
    """Parameters MUST NOT repeat (RFC 6749 §3.1); a repeated one is refused."""
    values: dict[str, str] = {}
    for key, value in pairs:
        if key in values:
            raise error()
        values[key] = value
    return values


def canonical_resource(value: str | None, settings: OAuthSettings) -> bool:
    """`PUBLIC_URL/mcp`, optionally with `/`, lower-case scheme and host, default port dropped (3.5)."""
    if value is None:
        return True
    parsed = redirects.parse(value)
    expected = redirects.parse(settings.resource)
    if parsed is None or expected is None:
        return False
    path = parsed.path[:-1] if parsed.path.endswith("/mcp/") else parsed.path
    return (parsed.scheme, parsed.host, parsed.port, path, parsed.query) == (
        expected.scheme,
        expected.host,
        expected.port,
        expected.path,
        "",
    )


def _log_missing_resource(client_id: str, kind: str | None) -> None:
    with _missing_resource_lock:
        if client_id in _missing_resource_logged or len(_missing_resource_logged) >= 1000:
            return
        _missing_resource_logged.add(client_id)
    record("authorize", "missing_resource", **_client_fields(client_id, kind))


def _scope_ok(scope: str | None) -> bool:
    """A requested scope must be a non-empty subset of the supported ones; beyond that, the consent decides."""
    if scope is None:
        return True
    items = scope.split()
    return bool(items) and all(item in SCOPES for item in items)


# ---------------------------------------------------------------------------
# GET /oauth/authorize (spec 3.2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthorizationStart:
    """The adapter sets the binding cookie to `binding` and sends the browser to the consent
    page with `request_id` in the URL fragment."""

    request_id: str
    binding: str


def _page_error(code: str, description: str) -> OAuthError:
    return OAuthError(code, description)


def start_authorization(params: Iterable[tuple[str, str]], client_ip: str) -> AuthorizationStart:
    """Validate an authorization request and park it in memory. Every refusal here is an
    error-page code: no redirect goes to an unvalidated URI (C14)."""
    settings, _config = _require_available()
    if not limits.authorize_limiter.allow("ip:" + client_ip):
        record("authorize", "rate_limited")
        raise _page_error("BUSY", "Too many sign-in attempts; try again in a minute.")
    query = _single_values(params, lambda: _page_error("INVALID_REQUEST", "A parameter is repeated."))
    client_id = query.get("client_id")
    try:
        # Cheap checks first, before any lookup or network fetch (S7).
        if query.get("response_type") != "code":
            raise _page_error("UNSUPPORTED_RESPONSE_TYPE", "Only the authorization code flow is supported.")
        challenge = query.get("code_challenge")
        if query.get("code_challenge_method") != "S256" or not isinstance(challenge, str):
            raise _page_error("INVALID_REQUEST", "PKCE with S256 is required.")
        if not _CHALLENGE.fullmatch(challenge):
            raise _page_error("INVALID_REQUEST", "PKCE with S256 is required.")
        if not _scope_ok(query.get("scope")):
            raise _page_error("INVALID_SCOPE", "The app asked for an unknown scope.")
        resource = query.get("resource")
        if not canonical_resource(resource, settings):
            raise _page_error("INVALID_TARGET", "The app asked for another server.")
        state = query.get("state")
        if state is not None and (
            len(state.encode("utf-8")) > MAX_STATE_BYTES or any(ord(c) < 32 or ord(c) == 127 for c in state)
        ):
            raise _page_error("INVALID_REQUEST", "The request is malformed.")
        if not clients.syntax_ok(client_id):
            raise _page_error("INVALID_CLIENT", "The app identifier is malformed.")
        redirect_uri = query.get("redirect_uri")
        if not isinstance(redirect_uri, str) or redirects.parse(redirect_uri) is None:
            raise _page_error("INVALID_REDIRECT_URI", "The app's return address is not allowed.")
        client = clients.resolve(client_id, settings)
        if not clients.redirect_allowed(client, redirect_uri):
            raise _page_error("INVALID_REDIRECT_URI", "The app's return address is not allowed.")
    except OAuthError as error:
        kind = clients.policy_kind(client_id, settings) if clients.syntax_ok(client_id) else None
        record("authorize", "refused", reason=error.code.lower(), **_client_fields(client_id, kind))
        raise
    if resource is None:
        _log_missing_resource(client.client_id, client.kind)
    binding = secrets.token_urlsafe(32)
    try:
        request_id = pending.store.add_request(
            pending.PendingRequest(
                binding_hash=pending.digest(binding),
                client_id=client.client_id,
                client_kind=client.kind,
                client_name=client.name,
                redirect_uri=redirect_uri,
                state=state,
                code_challenge=challenge,
                expires_at=0.0,
            )
        )
    except pending.StoreFull:
        record("authorize", "busy", **_client_fields(client.client_id, client.kind))
        # The redirect is validated by now: the error goes back to the client (RFC 6749 §4.1.2.1).
        params = {"error": "temporarily_unavailable", "state": state, "iss": settings.public_url}
        raise OAuthError(
            "BUSY",
            "Too many sign-ins are in progress; try again in a minute.",
            redirectable=True,
            redirect=redirects.with_query(redirect_uri, params),
        ) from None
    record("authorize", "ok", **_client_fields(client.client_id, client.kind))
    return AuthorizationStart(request_id, binding)


# ---------------------------------------------------------------------------
# Consent API (spec 3.3, 3.4)
# ---------------------------------------------------------------------------

_CONNECT_REFUSALS = {
    "local_login": "PASSWORD_SIGN_IN_NOT_ALLOWED",
    "admin_policy": "ADMIN_NOT_ALLOWED",
    "client_policy": "CLIENT_NOT_ALLOWED",
    "grant_limit": "GRANT_LIMIT",
}


def _request_refusal(error: pending.RequestRefused) -> OAuthError:
    return OAuthError(error.code, "")


def _session_facts(actor: dict, request: pending.PendingRequest, settings: OAuthSettings, now: datetime):
    return grants.GrantFacts(
        user_id=actor["id"],
        auth_generation=actor["auth_generation"],
        session_epoch=actor["session_epoch"],
        amr=actor["amr"],
        client_id=request.client_id,
        client_kind=request.client_kind,
        resource=settings.resource,
        created_at=now,
        expires_at=now + timedelta(days=settings.grant_days),
    )


def _connect_refusal(actor, request, settings, config, now) -> str | None:
    """Why this account may not connect this app now (spec 6.4 at the decision, 6.5), or None."""
    from another_s3_manager.access import service

    current = service.principal_for(actor["id"], expected_identity=(actor["id"], actor["auth_generation"])).user
    reason = grants.check(_session_facts(actor, request, settings, now), current, settings, config, now)
    if reason is None and grants.count_live(actor["id"], now, settings) >= grants.MAX_LIVE_GRANTS_PER_USER:
        reason = "grant_limit"
    return reason


def _recent(actor: dict, settings: OAuthSettings, now: datetime) -> bool:
    issued = actor.get("session_iat")
    return type(issued) is int and now.timestamp() - issued <= settings.recent_sign_in_minutes * 60


def read_authorization_request(actor: dict, request_id, binding) -> dict:
    """What the consent page shows. Requires the session (adapter), the binding cookie and a live,
    undecided request. Reading binds nothing: the decision does (C8)."""
    from another_s3_manager.access import service

    settings, config = _require_available()
    try:
        request = pending.store.peek(request_id, binding)
    except pending.RequestRefused as error:
        raise _request_refusal(error) from None
    now = _now()
    reason = _connect_refusal(actor, request, settings, config, now)
    redirect_host = redirects.display_host(request.redirect_uri)
    return {
        "client_name": request.client_name,
        "client_kind": request.client_kind,
        "client_id": request.client_id if request.client_kind == "unknown" else None,
        "client_host": clients.label_host(request.client_id, request.client_kind),
        "redirect_host": redirect_host,
        "account": {
            "username": actor["username"],
            "roles": len(service.allowed_roles(actor, config)),
            "is_admin": actor.get("is_admin") is True,
        },
        # The hard lifetime the consent page states (D2): activity never extends it.
        "access_days": settings.grant_days,
        "needs_recent_sign_in": not _recent(actor, settings, now),
        "allowed": reason is None,
        "refusal": _CONNECT_REFUSALS.get(reason, "NOT_ALLOWED") if reason else None,
    }


def decide_authorization(actor: dict, request_id, binding, *, approve: bool, allow_write: bool) -> str:
    """Approve or deny; returns the client redirect, built only from the stored URI (S10)."""
    return users.retry_on_configuration_change(
        lambda: _decide(actor, request_id, binding, approve=approve, allow_write=allow_write)
    )


def _decide(actor: dict, request_id, binding, *, approve: bool, allow_write: bool) -> str:
    from another_s3_manager.access import service

    settings, config = _require_available()
    try:
        request = pending.store.peek(request_id, binding)
    except pending.RequestRefused as error:
        raise _request_refusal(error) from None
    fields = {**_client_fields(request.client_id, request.client_kind), "user_id": actor["id"]}
    fields.update(is_admin=actor.get("is_admin") is True, amr=actor.get("amr"))
    now = _now()
    if approve:
        if not _recent(actor, settings, now):
            raise OAuthError("OAUTH_RECENT_SIGN_IN_REQUIRED", "Sign in again to approve this app.")
        service.require_password_current(actor)
        reason = _connect_refusal(actor, request, settings, config, now)
        if reason is not None:
            record("decision", "refused", reason=reason, **fields)
            code = "OAUTH_GRANT_LIMIT" if reason == "grant_limit" else "OAUTH_NOT_ALLOWED"
            raise OAuthError(code, "", reason=_CONNECT_REFUSALS.get(reason, "NOT_ALLOWED"))
    params = {"state": request.state, "iss": settings.public_url}
    # The consent decides the scope, whatever the client asked for (C2, D4).
    scope = "mcp:read mcp:write" if allow_write else "mcp:read"
    pending_code = (
        pending.PendingCode(
            request=request,
            user_id=actor["id"],
            auth_generation=actor["auth_generation"],
            session_epoch=actor["session_epoch"],
            amr=actor["amr"],
            scope=scope,
            expires_at=0.0,
        )
        if approve
        else None
    )
    try:
        # One step: a full code store refuses before the request is consumed, so a retry works.
        if pending_code is None:
            code = pending.store.decide(request_id, binding, request, None)
        else:
            # The code lives in memory; the writer transaction only holds publications off while
            # the configuration that allowed it is confirmed and the code is issued.
            with users.write_scope() as session:
                users.confirm_configuration(session, config)
                code = pending.store.decide(request_id, binding, request, pending_code)
    except pending.RequestRefused as error:
        raise _request_refusal(error) from None
    except pending.StoreFull:
        record("decision", "busy", **fields)
        raise OAuthError("BUSY", "Too many sign-ins are in progress; try again in a minute.") from None
    if code is None:
        record("decision", "denied", **fields)
        return redirects.with_query(request.redirect_uri, {"error": "access_denied", **params})
    record("decision", "approved", reason=scope, **fields)
    return redirects.with_query(request.redirect_uri, {"code": code, **params})


# ---------------------------------------------------------------------------
# POST /oauth/token (spec 3.6, 6.3)
# ---------------------------------------------------------------------------


def _token_error(code: str, description: str = "") -> OAuthError:
    return OAuthError(code, description)


def _token_response(grant_id: int, issued_at: datetime, refresh: str, scope: str, settings: OAuthSettings) -> dict:
    lifetime = settings.access_token_minutes * 60
    access = tokens.mint_access(
        grant_id, grants.to_microseconds(issued_at), int(issued_at.timestamp()) + lifetime, settings.resource
    )
    return {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": lifetime,
        "refresh_token": refresh,
        "scope": scope,
    }


def _pkce_ok(verifier, challenge: str) -> bool:
    if not isinstance(verifier, str) or not _VERIFIER.fullmatch(verifier):
        return False
    computed = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    return hmac.compare_digest(computed, challenge)


def exchange_token(form: Iterable[tuple[str, str]], client_ip: str) -> dict:
    """The token endpoint. Errors are RFC 6749 §5.2 codes (plus `rate_limited` → 429)."""
    settings, config = _load()
    if not config.get("mcp_enabled", True):
        raise OAuthError("OAUTH_UNAVAILABLE", "Not found")  # MCP off: every OAuth path is 404 (3.8)
    values = _single_values(form, lambda: _token_error("invalid_request", "A parameter is repeated."))
    grant_type = values.get("grant_type")
    client_id = values.get("client_id")
    if not isinstance(client_id, str) or not clients.syntax_ok(client_id):
        raise _token_error("invalid_request", "client_id is required.")
    key = f"{client_id}\0{client_ip}"
    if not limits.token_ip_limiter.allow("ip:" + client_ip) or not limits.token_limiter.allow(key):
        record("token", "rate_limited")
        raise _token_error("rate_limited", "Too many token requests; retry in a minute.")
    if not available(settings, config):
        raise _turned_off()
    if grant_type == "authorization_code":
        return _redeem(values, client_id, key, settings)
    if grant_type == "refresh_token":
        return _refresh(values, client_id)
    raise _token_error("unsupported_grant_type", "Use authorization_code or refresh_token.")


def _turned_off() -> OAuthError:
    """Spec 3.8: with OAuth off, refresh (and redemption) answer invalid_grant; grants are kept."""
    record("token", "refused", reason="oauth_disabled")
    return _token_error("invalid_grant", "Connecting apps is turned off on this server.")


def _load_for_write() -> tuple[OAuthSettings, dict]:
    """The configuration one attempt to write a grant is decided on, read again by each retry."""
    settings, config = _load()
    if not available(settings, config):
        raise _turned_off()
    return settings, config


def _redeem(values: dict, client_id: str, key: str, settings: OAuthSettings) -> dict:
    code, first = pending.store.redeem(values.get("code"))
    if code is None:
        limits.token_limiter.penalize(key)
        record("token", "refused", reason="invalid_code")
        raise _token_error("invalid_grant", "The authorization code is invalid or expired.")
    request = code.request
    fields = {**_client_fields(request.client_id, request.client_kind), "user_id": code.user_id, "amr": code.amr}
    now = _now()
    if not first:
        # RFC 6749 §10.5: a second redemption revokes what the first one created.
        if code.grant_id is not None and grants.revoke(code.grant_id, "code_reuse", now):
            record("token", "revoked", level=logging.WARNING, reason="code_reuse", grant_id=code.grant_id, **fields)
        limits.token_limiter.penalize(key)
        raise _token_error("invalid_grant", "The authorization code was already used.")
    if request.client_id != client_id:
        raise _token_error("invalid_grant", "The code was issued to another app.")
    if values.get("redirect_uri") != request.redirect_uri:
        raise _token_error("invalid_grant", "redirect_uri does not match the authorization request.")
    resource = values.get("resource")
    if not canonical_resource(resource, settings):
        raise _token_error("invalid_target", "The app asked for another server.")
    if not _pkce_ok(values.get("code_verifier"), request.code_challenge):
        limits.token_limiter.penalize(key)
        record("token", "refused", reason="pkce", **fields)
        raise _token_error("invalid_grant", "PKCE verification failed.")
    refresh, refresh_digest = tokens.new_refresh()

    def insert() -> tuple[int, OAuthSettings]:
        # The code is consumed by now: only the grant is decided again when the config moves.
        settings, config = _load_for_write()
        if not canonical_resource(resource, settings):
            raise _token_error("invalid_target", "The app asked for another server.")
        new = grants.NewGrant(
            facts=grants.GrantFacts(
                user_id=code.user_id,
                auth_generation=code.auth_generation,
                session_epoch=code.session_epoch,
                amr=code.amr,
                client_id=request.client_id,
                client_kind=request.client_kind,
                resource=settings.resource,
                created_at=now,
                expires_at=now + timedelta(days=settings.grant_days),
            ),
            client_name=request.client_name,
            redirect_host=redirects.display_host(request.redirect_uri),
            scope=code.scope,
            refresh_hash=refresh_digest,
        )
        return grants.insert(new, settings, config, now), settings

    try:
        grant_id, settings = users.retry_on_configuration_change(insert)
    except grants.GrantRefused as error:
        record("token", "refused", reason=error.reason, **fields)
        raise _token_error("invalid_grant", "This account may not connect this app now.") from None
    if pending.store.attach_grant(code, grant_id):
        grants.revoke(grant_id, "code_reuse", now)
        record("token", "revoked", level=logging.WARNING, reason="code_reuse", grant_id=grant_id, **fields)
        raise _token_error("invalid_grant", "The authorization code was already used.")
    record("token", "ok", grant_id=grant_id, **fields)
    return _token_response(grant_id, now, refresh, code.scope, settings)


def _refresh(values: dict, client_id: str) -> dict:
    presented = values.get("refresh_token")
    scope = values.get("scope")
    if not tokens.looks_like_refresh(presented):
        record("refresh", "refused", reason="malformed")
        raise _token_error("invalid_grant", "The refresh token is invalid.")
    if scope is not None and not _scope_ok(scope):
        raise _token_error("invalid_scope", "Unknown scope.")
    refresh, refresh_digest = tokens.new_refresh()
    now = _now()

    def rotate() -> tuple[grants.Rotation, OAuthSettings]:
        settings, config = _load_for_write()
        return grants.rotate(
            tokens.refresh_hash(presented), client_id, scope, refresh_digest, settings, config, now
        ), settings

    try:
        rotation, settings = users.retry_on_configuration_change(rotate)
    except grants.GrantRefused as error:
        if error.reason == "invalid_scope":
            raise _token_error("invalid_scope", "A refresh may only keep or narrow the granted scope.") from None
        record(
            "refresh",
            "refused",
            reason=error.reason,
            **_client_fields(client_id, clients.policy_kind(client_id, _load()[0])),
        )
        raise _token_error("invalid_grant", "The refresh token is invalid, expired or revoked.") from None
    record(
        "refresh",
        "ok",
        grant_id=rotation.grant_id,
        user_id=rotation.user_id,
        amr=rotation.amr,
        **_client_fields(client_id, rotation.client_kind),
    )
    return _token_response(rotation.grant_id, rotation.issued_at, refresh, rotation.scope, settings)


# ---------------------------------------------------------------------------
# POST /oauth/revoke (RFC 7009)
# ---------------------------------------------------------------------------


def revoke_token(form: Iterable[tuple[str, str]], client_ip: str) -> None:
    """Either token kind revokes the whole grant. Always succeeds from the client's view."""
    settings, _config = _require_available()
    if not limits.revoke_limiter.allow("ip:" + client_ip):
        record("revoke", "rate_limited")
        raise _token_error("rate_limited", "Too many revocation requests; retry in a minute.")
    try:
        values = _single_values(form, lambda: _token_error("invalid_request"))
    except OAuthError:
        return
    token = values.get("token")
    grant_id = None
    if isinstance(token, str) and token.startswith(tokens.ACCESS_PREFIX):
        parsed = tokens.parse_access(token, settings.resource)
        grant_id = parsed[0] if parsed else None
    elif tokens.looks_like_refresh(token):
        grant_id = grants.find_by_refresh(tokens.refresh_hash(token))
    if grant_id is None:
        record("revoke", "unknown")
        return
    client_id = values.get("client_id")
    if client_id is not None and grants.client_of(grant_id) != client_id:
        record("revoke", "client_mismatch", grant_id=grant_id)
        return
    if grants.revoke(grant_id, "client_revoked", _now()):
        record("revoke", "ok", grant_id=grant_id)


# ---------------------------------------------------------------------------
# /mcp bearer use (spec 4, 6.4)
# ---------------------------------------------------------------------------

OAUTH_INVALID_TOKEN = "oauth_invalid_token"
OAUTH_DISABLED = "oauth_disabled"


def authenticate_access_token(token: str, config_loader: Callable[[], dict]) -> BearerAuthentication:
    """The OAuth branch of the bearer dispatcher. AuthenticationError on any refusal."""
    return users.retry_on_configuration_change(lambda: _authenticate_access_token(token, config_loader))


def _authenticate_access_token(token: str, config_loader: Callable[[], dict]) -> BearerAuthentication:
    from another_s3_manager.access import service

    config = config_loader()
    settings = mcp_oauth_settings(config)
    if not available(settings, config):
        raise AuthenticationError(OAUTH_DISABLED, "Connecting apps is turned off on this server")
    parsed = tokens.parse_access(token, settings.resource)
    now = _now()
    if parsed is None or parsed[2] <= int(now.timestamp()):
        raise AuthenticationError(OAUTH_INVALID_TOKEN, "Invalid, expired or revoked token")
    grant_id, issued_at_us, _ = parsed
    try:
        used = grants.use(grant_id, issued_at_us, settings, config, now)
    except grants.GrantRefused as error:
        if error.reason not in grants.KEEP_ON_REFUSAL and error.reason != "unknown_grant":
            record("use", "revoked", grant_id=grant_id, reason=error.reason)
        raise AuthenticationError(OAUTH_INVALID_TOKEN, "Invalid, expired or revoked token") from None
    principal = Principal(used.user)
    projected = service.allowed_roles(principal.to_user_dict(), config)
    return BearerAuthentication(used.token, principal, projected, kind="oauth", grant_id=grant_id)


# ---------------------------------------------------------------------------
# Connected apps (the user's own list)
# ---------------------------------------------------------------------------


def list_connected_apps(actor: dict) -> list[dict]:
    """The account's own apps with their effective state (the 6.4 check, never revoking)."""
    settings, config = _load()
    return grants.list_for_user(actor["id"], settings, config, _now())


def disconnect_app(actor: dict, grant_id: int) -> None:
    if type(grant_id) is not int or not grants.disconnect(actor["id"], grant_id, _now()):
        raise OAuthError("GRANT_NOT_FOUND", "App not found")
    record("revoke", "disconnected", grant_id=grant_id, user_id=actor["id"])
