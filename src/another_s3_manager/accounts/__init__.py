"""Accounts context public API: the only import surface outside this package.

Accounts parses s3manager environment roles and validates bucket lists.
It stays independent of config, Access, Storage, S3 clients and frameworks.
Config publishes the resulting roles.
"""

from another_s3_manager.accounts.roles import validate_allowed_buckets
from another_s3_manager.accounts.s3manager_env import EnvBootstrap, parse_s3manager_env

__all__ = ["EnvBootstrap", "parse_s3manager_env", "validate_allowed_buckets"]
