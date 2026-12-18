"""Web authentication dependencies and compatibility helper exports."""

import hashlib
import logging
import os
import secrets
from typing import Any, Dict, Literal
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request, status

from another_s3_manager import access, config, constants
from another_s3_manager.access import (
    check_ban as check_ban,
)
from another_s3_manager.access import (
    create_access_token as create_access_token,
)
from another_s3_manager.access import (
    generate_csrf_token as generate_csrf_token,
)
from another_s3_manager.access import (
    get_jwt_secret_key as get_jwt_secret_key,
)
from another_s3_manager.access import (
    hash_password as hash_password,
)
from another_s3_manager.access import (
    pwd_context as pwd_context,
)
from another_s3_manager.access import (
    record_login_attempt as record_login_attempt,
)
from another_s3_manager.access import (
    verify_password as verify_password,
)
from another_s3_manager.constants import MAX_LOGIN_ATTEMPTS as MAX_LOGIN_ATTEMPTS

_WEB_AUTH_ERRORS = {
    "cookie": {
        "missing_credentials": (401, "Not authenticated", None),
        "invalid_session": (401, "Invalid authentication credentials", None),
        "user_not_found": (401, "User not found", None),
    },
    "login": {
        "LOCAL_LOGIN_DISABLED": (403, lambda error: {"code": error.code, "message": error.message}, "invalid_password"),
        # Same answer as a wrong password (C-06); the metric still tells bans apart.
        "banned": (401, None, "banned"),
        "invalid_password": (401, None, "invalid_password"),
    },
    "download": {"refused": (401, "Authentication required", None)},
    "account": {
        "password_policy": (422, lambda error: {"error": error.message, **error.details}, None),
        "MANAGED_BY_SSO": (409, lambda error: {"code": error.code, "message": error.message}, None),
        "NO_LOCAL_PASSWORD": (409, lambda error: {"code": error.code, "message": error.message}, None),
        "LAST_LOCAL_ADMIN": (409, lambda error: {"code": error.code, "message": error.message}, None),
        "unknown_role_grants": (400, None, None),
        "self_delete": (400, None, None),
        "self_demote": (400, None, None),
        "self_disable": (400, None, None),
        "admin_required": (403, None, None),
        "account_not_found": (404, None, None),
        "incorrect_current_password": (401, None, None),
        "same_password": (400, None, None),
        "user_not_found": (401, "User not found", None),
    },
}

# SSO link refusals (ASM-91): a code and a fixed message, never the submitted values.
_SSO_LINK_ERROR_STATUS = {
    "INVALID_JSON": 400,
    "INVALID_LINK_MODE": 400,
    "LINK_SAME_ACCOUNT": 400,
    "CONFIRM_USERNAME_MISMATCH": 400,
    "PASSWORD_REQUIRED": 400,
    "NOT_LOCAL": 409,
    "ALREADY_LINKED": 409,
    "LINK_TARGET_DISABLED": 409,
    "SOURCE_IS_SELF": 409,
    "SOURCE_NOT_SSO": 409,
    "SOURCE_DISABLED": 409,
    "LINK_STATE_CHANGED": 409,
    "EMAIL_LINKING_OFF": 409,
    "SSO_NOT_CONFIGURED": 409,
    "ADMIN_NEEDS_MERGE": 409,
    "LINK_EMAIL_PENDING": 409,
    "LINK_EMAIL_IN_USE": 409,
    "NOT_LINKED": 409,
    "LOCAL_LOGIN_UNAVAILABLE": 409,
    "INVALID_LINK_DAYS": 422,
    "INVALID_LINK_EMAIL": 422,
}
_WEB_AUTH_ERRORS["account"].update(
    {
        code: (status_code, lambda error: {"code": error.code, "message": error.message}, None)
        for code, status_code in _SSO_LINK_ERROR_STATUS.items()
    }
)

_TOKEN_ERROR_STATUS = {
    "no_fields": 400,
    "read_cap_out_of_range": 400,
    "admin_required": 403,
    "pat_not_allowed": 403,
    "revoke_forbidden": 403,
    "update_forbidden": 403,
    "user_not_found": 404,
    "token_not_found": 404,
    "token_revoked": 404,
    "owner_not_found": 404,
    "name_conflict": 409,
    "token_limit": 422,
}


def map_web_token_error(error: access.TokenError, *, admin: bool = False, revoke: bool = False) -> HTTPException:
    """Preserve the distinct admin conflict and revoke details."""
    detail = error.message
    if admin and error.code == "name_conflict":
        detail += " for this user"
    if revoke and error.code == "token_not_found":
        detail = "Token not found"
    return HTTPException(status_code=_TOKEN_ERROR_STATUS[error.code], detail=detail)


_WEB_OIDC_ERRORS = {
    "start": {"OIDC_DISABLED": 404, "default": 503},
    "callback": {"OIDC_DISABLED": 404, "default": None},
}


def map_web_oidc_error(door: Literal["start", "callback"], code: str | None) -> int | None:
    """Map OIDC refusals; None keeps the callback's normal redirect/session path."""
    mapping = _WEB_OIDC_ERRORS[door]
    return mapping.get(code, mapping["default"])


# A browser that follows the login button must land on the sign-in page with a
# readable reason, not on a JSON body. API clients keep the JSON status.
_WEB_OIDC_START_PAGE_ERRORS = {"OIDC_UNAVAILABLE": "idp_unavailable"}


def oidc_start_error_page(code: str | None, accept: str | None) -> str | None:
    """The sign-in page URL for a refused start reached by browser navigation."""
    reason = _WEB_OIDC_START_PAGE_ERRORS.get(code or "")
    if reason and "text/html" in (accept or ""):
        return "/login?sso_error=" + reason
    return None


for _door in ("cookie", "login", "account"):
    _WEB_AUTH_ERRORS[_door].update(
        {
            code: (
                401,
                "Incorrect username or password" if _door == "login" else "Invalid authentication credentials",
                "invalid_password" if _door == "login" else None,
            )
            for code in access.CURRENT_ACCOUNT_DENIALS
        }
    )
_WEB_AUTH_ERRORS["cookie"]["incorrect_current_password"] = (401, "Current password is incorrect", None)
_WEB_AUTH_ERRORS["cookie"][access.PASSWORD_CHANGE_REQUIRED] = (
    403,
    lambda error: {"code": error.code, "message": error.message},
    None,
)


def map_web_auth_error(
    door: Literal["cookie", "login", "download", "account"], error: access.AccessDenied | None = None
) -> tuple[int, Any, str | None]:
    """Preserve each web door's legacy status, detail and metric reason."""
    code = error.code if error is not None else "missing_credentials"
    status_code, detail, reason = _WEB_AUTH_ERRORS[door]["refused" if door == "download" else code]
    if callable(detail):
        detail = detail(error)
    return status_code, detail if detail is not None else error.message, reason


# The one home for browser cookie names, paths and attributes. With Secure cookies
# (the default) both cookies carry the __Host- prefix: Secure, Path=/, no Domain, so a
# sibling subdomain cannot plant them. COOKIE_SECURE=false (plain HTTP on local or
# trusted networks) keeps the historical names and paths. Under a base path (ASM-86) every
# name gains a "-<12 hex of sha256(base)>" suffix, so two instances on one host name keep
# independent sessions while __Host- still forces Path=/; without a base the names are
# unchanged and existing sessions survive the upgrade.
_HOST_PREFIX = "__Host-"
_LEGACY_SESSION_COOKIE = "access_token"
_OIDC_TX_LEGACY_PATH = "/api/auth/oidc/"
# transaction_cookie_name keeps at most 8 characters of the state after the prefix.
_TX_ID_MAX_LENGTH = 8
_logger = logging.getLogger(__name__)


def cookies_secure() -> bool:
    return constants.COOKIE_SECURE


def _cookie_suffix() -> str:
    base = config.base_path()
    return "-" + hashlib.sha256(base.encode("utf-8")).hexdigest()[:12] if base else ""


def cookie_name(base_name: str) -> str:
    """The browser cookie name for `base_name`: unchanged at the root, suffixed under a base path."""
    return base_name + _cookie_suffix()


def _oidc_tx_path() -> str:
    """The COOKIE_SECURE=false transaction cookie path as the browser sees it (base included)."""
    return config.base_path() + _OIDC_TX_LEGACY_PATH


def session_cookie_name() -> str:
    return cookie_name(_HOST_PREFIX + _LEGACY_SESSION_COOKIE if cookies_secure() else _LEGACY_SESSION_COOKIE)


def session_cookie(request: Request) -> str | None:
    """The session token; in Secure mode a leftover plain access_token is not a session."""
    return request.cookies.get(session_cookie_name())


def _delete_legacy_session_cookie(response) -> None:
    if cookies_secure():
        response.delete_cookie(cookie_name(_LEGACY_SESSION_COOKIE), path="/")


def set_session_cookie(response, token: str, max_age: int) -> None:
    secure = cookies_secure()
    _delete_legacy_session_cookie(response)
    response.set_cookie(
        session_cookie_name(),
        token,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
        max_age=max_age,
    )


def clear_session_cookie(response) -> None:
    secure = cookies_secure()
    response.delete_cookie(session_cookie_name(), path="/", httponly=True, secure=secure, samesite="strict")
    _delete_legacy_session_cookie(response)


# MCP OAuth browser binding (S5): one cookie holds at most one pending authorization request,
# so a newer authorize overwrites it. SameSite=Lax: the browser arrives by top-level navigation.
_OAUTH_REQUEST_COOKIE = "asm_oauth_req"
OAUTH_REQUEST_COOKIE_MAX_AGE = 600


def oauth_request_cookie_name() -> str:
    return cookie_name((_HOST_PREFIX if cookies_secure() else "") + _OAUTH_REQUEST_COOKIE)


def oauth_request_cookie(request: Request) -> str | None:
    return request.cookies.get(oauth_request_cookie_name())


def set_oauth_request_cookie(response, value: str) -> None:
    response.set_cookie(
        oauth_request_cookie_name(),
        value,
        max_age=OAUTH_REQUEST_COOKIE_MAX_AGE,
        httponly=True,
        secure=cookies_secure(),
        samesite="lax",
        path="/",
    )


def clear_oauth_request_cookie(response) -> None:
    response.delete_cookie(
        oauth_request_cookie_name(), path="/", httponly=True, secure=cookies_secure(), samesite="lax"
    )


def oidc_transaction_cookies(request: Request) -> Dict[str, str]:
    """Transaction cookies under Access's names; cookies of the other mode or another base path are ignored."""
    prefix = (_HOST_PREFIX if cookies_secure() else "") + access.TX_COOKIE_PREFIX
    suffix = _cookie_suffix()
    cookies = {}
    for name, value in request.cookies.items():
        if not name.startswith(prefix) or not name.endswith(suffix):
            continue
        tx_id = name[len(prefix) : len(name) - len(suffix)]
        # A longer id is another instance's suffixed name (only reachable without a base).
        if len(tx_id) <= _TX_ID_MAX_LENGTH:
            cookies[access.TX_COOKIE_PREFIX + tx_id] = value
    return cookies


def apply_oidc_cookie_operations(response, operations) -> None:
    secure = cookies_secure()
    prefix, path = (_HOST_PREFIX, "/") if secure else ("", _oidc_tx_path())
    for operation in operations:
        if operation.max_age:
            response.set_cookie(
                cookie_name(prefix + operation.name),
                operation.value,
                max_age=operation.max_age,
                httponly=True,
                secure=secure,
                samesite="lax",
                path=path,
            )
        else:
            response.delete_cookie(
                cookie_name(prefix + operation.name), path=path, httponly=True, secure=secure, samesite="lax"
            )


def log_cookie_mode() -> None:
    if not cookies_secure():
        _logger.warning(
            "COOKIE_SECURE=false: cookies lack the Secure flag and the __Host- prefix. "
            "Plain HTTP is for local or trusted networks only."
        )


def _decode_session_payload(request: Request):
    return access.decode_session_payload(session_cookie(request) or "")


def has_valid_session(request: Request) -> bool:
    return access.session_token_is_wellformed(session_cookie(request) or "")


# The only web doors open to a session whose password an admin set (must_change_password):
# read the own profile and change the password. Logout needs no session. Paths are
# internal (BasePathMiddleware already stripped the base).
_PASSWORD_CHANGE_DOORS = frozenset({("GET", "/api/me"), ("PUT", "/api/me/password")})


def require_password_current(request: Request, user: Dict[str, Any]) -> None:
    """Apply Access's must_change_password rule to every web door but the ones above (C-07)."""
    try:
        access.require_password_current(user)
    except access.AuthenticationError as error:
        if (request.method, request.url.path) in _PASSWORD_CHANGE_DOORS:
            return
        status_code, detail, _ = map_web_auth_error("cookie", error)
        raise HTTPException(status_code=status_code, detail=detail) from None


def get_current_user(request: Request) -> Dict[str, Any]:
    token = session_cookie(request)
    if not token:
        status_code, detail, _ = map_web_auth_error("cookie")
        raise HTTPException(status_code=status_code, detail=detail)
    try:
        user = access.authenticate_session(token).to_user_dict()
    except access.AuthenticationError as error:
        status_code, detail, _ = map_web_auth_error("cookie", error)
        raise HTTPException(status_code=status_code, detail=detail) from None
    require_password_current(request, user)
    return user


def verify_csrf_token(request: Request, current_user: Dict[str, Any] = Depends(get_current_user)) -> bool:
    """Verify CSRF token from request header."""
    csrf_token = request.headers.get("X-CSRF-Token")
    if not csrf_token:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token missing")

    expected_token = current_user.get("csrf_token")
    if not expected_token:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token not found in session")

    if not secrets.compare_digest(csrf_token, expected_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    return True


_SAME_ORIGIN_FETCH_SITES = frozenset({"same-origin", "none"})


def _origin_of(url: str) -> str | None:
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def _request_is_same_origin(request: Request) -> bool:
    """Whether a cookie-setting or cookie-clearing POST comes from ASM's own pages.

    1. `Sec-Fetch-Site` (sent by every current browser, not settable by page script)
       decides alone when present: only `same-origin` or `none` (typed or bookmarked)
       pass; `same-site` and `cross-site` are refused.
    2. Without it, `Origin` (else `Referer`) must name this host (the `Host` header,
       either scheme, so TLS terminated at a proxy still matches) or the origin of
       `PUBLIC_URL` (for proxies that rewrite `Host`). `Origin: null` carries no
       origin and counts as absent: browsers send it for every POST from a page with
       `Referrer-Policy: no-referrer`, which ASM sets on /login itself.
    3. With none of these headers the request is not a browser form post (curl,
       scripts, proxies that strip all three, or a browser too old for
       `Sec-Fetch-Site`) and passes; the session cookie itself is `SameSite=Strict`.
    The base path plays no part: an origin carries no path.
    """
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None:
        return fetch_site.strip().lower() in _SAME_ORIGIN_FETCH_SITES
    claimed = (request.headers.get("origin") or "").strip()
    if not claimed or claimed.lower() == "null":
        referer = request.headers.get("referer")
        if referer is None:
            return True
        claimed = referer
    claimed = _origin_of(claimed)
    if claimed is None:
        return False
    host = request.headers.get("host", "").lower()
    allowed = {f"http://{host}", f"https://{host}"} if host else set()
    public = _origin_of(os.environ.get("PUBLIC_URL", "").strip())
    if public:
        allowed.add(public)
    return claimed in allowed


def require_same_origin(request: Request) -> None:
    """Refuse cross-site sign-in and sign-out (login CSRF, logout CSRF; C-08)."""
    if not _request_is_same_origin(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "CROSS_SITE_REQUEST", "message": "Cross-site sign-in requests are refused"},
        )


def get_current_admin_user(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    """Get current user and verify admin privileges."""
    if not current_user.get("is_admin", False):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    return current_user
