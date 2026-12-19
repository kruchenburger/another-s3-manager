"""Keep the Configuration import contracts exhaustive, and the injected config module complete."""

import tomllib
import typing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "src" / "another_s3_manager"


def _contracts():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return {c["id"]: c for c in config["tool"]["importlinter"]["contracts"]}


def _covered(children, consumers, contract):
    return children <= set(contract["forbidden_modules"]) and consumers <= set(contract["source_modules"])


def test_every_configuration_child_and_consumer_is_covered():
    contract = _contracts()["configuration-api-only"]
    children = {
        "another_s3_manager.configuration." + p.stem
        for p in (PACKAGE / "configuration").glob("*.py")
        if p.name != "__init__.py"
    }
    consumers = {"another_s3_manager." + p.stem for p in PACKAGE.glob("*.py") if p.stem != "__init__"}
    consumers |= {
        "another_s3_manager." + p.parent.name for p in PACKAGE.glob("*/__init__.py") if p.parent.name != "configuration"
    }
    assert children, "the Configuration package has internal modules"
    assert "another_s3_manager.access" in consumers
    assert _covered(children, consumers, contract)
    assert not _covered(children | {"another_s3_manager.configuration.future"}, consumers, contract)
    assert not _covered(children, consumers | {"another_s3_manager.future"}, contract)
    assert not contract.get("ignore_imports")


def test_configuration_uses_only_the_public_api_of_other_contexts():
    contracts = _contracts()
    for name in ("access-api-only", "storage-api-only", "accounts-api-only"):
        assert "another_s3_manager.configuration" in contracts[name]["source_modules"], name


def test_config_module_supplies_everything_configuration_reads_from_it():
    """The module is injected whole, so a renamed resolver would otherwise fail only when reached."""
    from another_s3_manager import config, configuration
    from another_s3_manager.configuration.document import AccessRules

    supplied = typing.get_protocol_members(configuration.ConfigurationFile)
    assert {"CONFIG_FILE", "_config_cache", "is_config_writable", "env_role_names"} <= supplied
    assert {name for name in supplied if not hasattr(config, name)} == set()
    assert {name for name in typing.get_protocol_members(AccessRules) if not hasattr(config.access, name)} == set()


def test_public_api_declares_its_exports():
    from another_s3_manager import configuration

    assert configuration.__all__
    for name in configuration.__all__:
        assert hasattr(configuration, name), name
