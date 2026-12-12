"""Access answers whether `admin` still signs in with the public default (ASM-62 compat refusal)."""

import pytest

from another_s3_manager import access
from another_s3_manager.constants import DEFAULT_ADMIN_PASSWORD
from another_s3_manager.database import session_scope
from another_s3_manager.models import User


def add_user(username, password, **fields):
    with session_scope() as session:
        session.add(User(username=username, password_hash=access.hash_password(password), is_admin=True, **fields))


@pytest.mark.parametrize(
    ("env", "expected"), [(None, True), ("", True), (DEFAULT_ADMIN_PASSWORD, True), ("S3cure!", False)]
)
def test_empty_table_follows_the_seed_value(monkeypatch, env, expected):
    if env is None:
        monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    else:
        monkeypatch.setenv("ADMIN_PASSWORD", env)
    assert access.admin_password_is_default() is expected


def test_stored_default_hash_is_default_whatever_the_env(monkeypatch):
    monkeypatch.setenv("ADMIN_PASSWORD", "S3cure!")
    add_user("admin", DEFAULT_ADMIN_PASSWORD)
    assert access.admin_password_is_default() is True


def test_changed_admin_password_is_not_default(monkeypatch):
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    add_user("admin", "Changed-1234")
    assert access.admin_password_is_default() is False


@pytest.mark.parametrize("fields", [{"is_disabled": True}, {"auth_source": "oidc"}])
def test_disabled_or_sso_admin_is_not_a_local_default(fields):
    add_user("admin", DEFAULT_ADMIN_PASSWORD, **fields)
    assert access.admin_password_is_default() is False


def test_other_users_without_admin_will_not_be_seeded(monkeypatch):
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    add_user("ops", DEFAULT_ADMIN_PASSWORD)
    assert access.admin_password_is_default() is False


def test_admin_password_set_via_reports_provenance():
    assert access.admin_password_set_via() is None
    add_user("admin", DEFAULT_ADMIN_PASSWORD, password_set_via="ui")
    assert access.admin_password_set_via() == "ui"
