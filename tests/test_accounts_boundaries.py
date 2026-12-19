"""Keep the Accounts import contracts exhaustive as the package grows."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "another_s3_manager"


def _contracts():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return {c["id"]: c for c in config["tool"]["importlinter"]["contracts"]}


def _covered(children, consumers, contract):
    return children <= set(contract["forbidden_modules"]) and consumers <= set(contract["source_modules"])


def test_every_accounts_child_and_consumer_is_covered():
    contract = _contracts()["accounts-api-only"]
    assert {"another_s3_manager.cli", "another_s3_manager.schema"} <= set(contract["source_modules"])
    children = {
        "another_s3_manager.accounts." + p.stem for p in (PACKAGE / "accounts").glob("*.py") if p.name != "__init__.py"
    }
    consumers = {"another_s3_manager." + p.stem for p in PACKAGE.glob("*.py") if p.stem != "__init__"}
    consumers |= {"another_s3_manager.access", "another_s3_manager.storage"}
    assert children, "the Accounts package has internal modules"
    assert _covered(children, consumers, contract)
    assert not _covered(children | {"another_s3_manager.accounts.future"}, consumers, contract)
    assert not _covered(children, consumers | {"another_s3_manager.future"}, contract)


def test_accounts_package_stays_pure_and_other_contexts_never_import_it():
    contracts = _contracts()
    pure = contracts["accounts-package-pure"]
    assert pure["source_modules"] == ["another_s3_manager.accounts"]
    assert {
        "another_s3_manager.access",
        "another_s3_manager.config",
        "another_s3_manager.storage",
        "another_s3_manager.s3_client",
        "another_s3_manager.main",
        "another_s3_manager.cli",
        "another_s3_manager.mcp_server",
        "fastapi",
        "boto3",
        "botocore",
    } <= set(pure["forbidden_modules"])
    access_no_adapters = contracts["access-no-adapters"]
    assert "another_s3_manager.accounts" in access_no_adapters["forbidden_modules"]
    # Only the edges of config and its update rules are exempt (the Accounts and Storage rules);
    # a direct Access -> Accounts or Access -> Storage import still breaks it.
    assert access_no_adapters["ignore_imports"] == [
        "another_s3_manager.config -> another_s3_manager.accounts",
        "another_s3_manager.config -> another_s3_manager.storage",
        "another_s3_manager.configuration.document -> another_s3_manager.accounts",
        "another_s3_manager.configuration.document -> another_s3_manager.storage",
        "another_s3_manager.configuration.legacy_settings -> another_s3_manager.storage",
    ]
    assert "another_s3_manager.accounts" in contracts["access-api-only"]["source_modules"]
    assert "another_s3_manager.accounts" in contracts["storage-api-only"]["source_modules"]
    assert not pure.get("ignore_imports") and not contracts["accounts-api-only"].get("ignore_imports")


def test_accounts_public_api_declares_its_exports():
    from another_s3_manager import accounts

    assert accounts.__all__ == ["EnvBootstrap", "parse_s3manager_env", "validate_allowed_buckets"]
    for name in accounts.__all__:
        assert hasattr(accounts, name), name
