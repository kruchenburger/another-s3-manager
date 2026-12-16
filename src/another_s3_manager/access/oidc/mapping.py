"""The sole claim-to-access policy. No provider-specific grant rewriting."""

import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)


# Claims an IdP may assert without verification; they qualify only with email_verified.
VERIFIED_EMAIL_CLAIMS = frozenset({"hd", "email"})

# Access rules may only name claims the IdP controls. Everything else is refused (fail closed).
ACCESS_RULE_CLAIMS = frozenset({"sub", "email", "hd", "groups", "roles", "realm_access.roles"})
ACCESS_RULE_CLAIMS_TEXT = (
    "sub, email, hd, groups, roles, realm_access.roles, resource_access.<client>.roles "
    "or the claim named by auth.oidc.groups_claim"
)

# Standard OIDC profile claims (and Entra's mutable upn/unique_name) the user may be able
# to edit themselves; a groups_claim rooted in one of them would bypass the allowlist.
USER_EDITABLE_CLAIMS = frozenset(
    {
        "name",
        "given_name",
        "family_name",
        "middle_name",
        "nickname",
        "preferred_username",
        "profile",
        "picture",
        "website",
        "gender",
        "birthdate",
        "zoneinfo",
        "locale",
        "updated_at",
        "address",
        "phone_number",
        "phone_number_verified",
        "email",
        "email_verified",
        "hd",
        "upn",
        "unique_name",
    }
)


def groups_claim_allowed(groups_claim):
    if not isinstance(groups_claim, str):
        return False
    # OIDC language-tagged variants (`name#ja-Kana-JP`) are as editable as the base claim.
    root = groups_claim.split(".")[0].split("#")[0]
    return root not in USER_EDITABLE_CLAIMS


def rule_claim_allowed(claim, groups_claim="groups"):
    """The single allowlist for claims an access rule may name."""
    if not isinstance(claim, str):
        return False
    if claim in ACCESS_RULE_CLAIMS:
        return True
    if groups_claim_allowed(groups_claim) and claim == groups_claim:
        return True
    parts = claim.split(".")
    return len(parts) == 3 and parts[0] == "resource_access" and bool(parts[1]) and parts[2] == "roles"


def verified_email(claims):
    return claims.get("email_verified") is True


def claim_at(claims, path):
    value = claims
    for component in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(component)
    return value


@dataclass(frozen=True)
class MappingResult:
    roles: tuple[str, ...]
    admin: bool
    matched_rules: int
    admitted: bool = False

    @property
    def eligible(self):
        return self.admin or bool(self.roles) or self.admitted


def evaluate_mapping(claims, config):
    settings = config.get("auth", {}).get("oidc", {})
    rules = settings.get("role_mapping", {}).get("rules", [])
    names = {role["name"] for role in config.get("roles", []) if role.get("name")}
    overage = isinstance(claims.get("_claim_names"), dict) and "groups" in claims["_claim_names"]
    if overage:
        logger.warning("OIDC group overage; use filtered groups or app roles")
    groups_claim = settings.get("groups_claim", "groups")
    roles, admin, admitted, count, unknown = set(), False, False, 0, False
    for rule in rules:
        # Settings validation refuses such rules; skipping here keeps any other path fail closed.
        if not rule_claim_allowed(rule.get("claim"), groups_claim):
            logger.warning("OIDC mapping rule on a disallowed claim skipped")
            continue
        if overage and rule["claim"] == groups_claim:
            continue
        value = claim_at(claims, rule["claim"])
        matches = (
            value == rule["value"]
            if isinstance(value, str)
            else (isinstance(value, list) and all(isinstance(item, str) for item in value) and rule["value"] in value)
        )
        if rule["claim"] in VERIFIED_EMAIL_CLAIMS and not verified_email(claims):
            matches = False
        if matches:
            count += 1
            admin |= rule.get("admin", False) is True
            admitted |= rule.get("admit", False) is True
            roles.update(name for name in rule.get("roles", []) if name in names)
            unknown |= any(name not in names for name in rule.get("roles", []))
    if unknown:
        logger.warning("OIDC mapping references unavailable roles")
    return MappingResult(tuple(sorted(roles)), admin, count, admitted)
