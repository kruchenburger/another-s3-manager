"""Accounts context public API: the only import surface outside this package.

Today it owns one rule: an s3manager environment block becomes ASM role definitions plus
startup diagnostics. Pure (enforced by import-linter): no config, Access, Storage, S3 client
or framework; `config.py` publishes the roles it returns.
"""

from another_s3_manager.accounts.s3manager_env import EnvBootstrap, parse_s3manager_env

__all__ = ["EnvBootstrap", "parse_s3manager_env"]
