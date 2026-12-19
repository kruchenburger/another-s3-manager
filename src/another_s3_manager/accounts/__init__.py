"""Accounts context public API: the only import surface outside this package.

Accounts parses s3manager environment roles and validates role definitions.
It stays independent of config, Access, Storage, S3 clients and frameworks.
Config publishes the resulting roles.
"""

# Keep the existing wildcard export list stable. Config uses the named validators.
from another_s3_manager.accounts.endpoints import EndpointPolicy as EndpointPolicy
from another_s3_manager.accounts.endpoints import classify_address as classify_address
from another_s3_manager.accounts.endpoints import displayed_endpoint as displayed_endpoint
from another_s3_manager.accounts.endpoints import endpoint_origin as endpoint_origin
from another_s3_manager.accounts.endpoints import invalid_endpoint_message as invalid_endpoint_message
from another_s3_manager.accounts.endpoints import parse_endpoint_policy as parse_endpoint_policy
from another_s3_manager.accounts.roles import require_connection_fields as require_connection_fields
from another_s3_manager.accounts.roles import role_definition_problem as role_definition_problem
from another_s3_manager.accounts.roles import validate_allowed_buckets
from another_s3_manager.accounts.roles import validate_role_definition as validate_role_definition
from another_s3_manager.accounts.roles import validate_role_names as validate_role_names
from another_s3_manager.accounts.s3manager_env import EnvBootstrap, parse_s3manager_env

__all__ = ["EnvBootstrap", "parse_s3manager_env", "validate_allowed_buckets"]
