"""Database equality must preserve distinct account names and OIDC subjects."""

import pytest

from another_s3_manager import users
from another_s3_manager.access.oidc.identities import find_identity, insert_identity
from another_s3_manager.database import session_scope


@pytest.mark.parametrize("pair", [("Alice", "alice"), ("name", "name "), ("é", "e\u0301"), ("a🚀", "a🌍")])
def test_exact_name_and_subject(pair):
    accounts = [users.create_user(name, "hash", allowed_roles=list(pair)) for name in pair]
    assert accounts[0]["id"] != accounts[1]["id"]
    with session_scope() as session:
        for account, name in zip(accounts, pair, strict=True):
            insert_identity(session, user_id=account["id"], issuer="issuer", subject=name)
    for account, name in zip(accounts, pair, strict=True):
        stored = users.get_user_by_username(name)
        assert stored["id"] == account["id"] == find_identity("issuer", name)["user_id"]
        assert stored["username"] == name
        assert stored["allowed_roles"] == sorted(pair)
