"""OIDC persistence API; no network, callback or claim-mapping behavior."""

from .identities import find_identity
from .transactions import consume_login_transaction

__all__ = ["find_identity", "consume_login_transaction"]
