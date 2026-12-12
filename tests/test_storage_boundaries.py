"""Keep the Storage import contracts exhaustive as the package grows."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "another_s3_manager"


def _contracts():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return {c["id"]: c for c in config["tool"]["importlinter"]["contracts"]}


def _covered(children, consumers, contract):
    return children <= set(contract["forbidden_modules"]) and consumers <= set(contract["source_modules"])


def test_every_storage_child_and_consumer_is_covered():
    contract = _contracts()["storage-api-only"]
    children = {
        "another_s3_manager.storage." + p.stem for p in (PACKAGE / "storage").glob("*.py") if p.name != "__init__.py"
    }
    consumers = {"another_s3_manager." + p.stem for p in PACKAGE.glob("*.py") if p.stem != "__init__"}
    consumers.add("another_s3_manager.access")
    assert children, "the Storage package has internal modules"
    assert _covered(children, consumers, contract)
    assert not _covered(children | {"another_s3_manager.storage.future"}, consumers, contract)
    assert not _covered(children, consumers | {"another_s3_manager.future"}, contract)


def test_storage_package_stays_pure_and_access_never_imports_it():
    contracts = _contracts()
    pure = contracts["storage-package-pure"]
    assert pure["source_modules"] == ["another_s3_manager.storage"]
    assert {
        "another_s3_manager.access",
        "another_s3_manager.config",
        "another_s3_manager.constants",
        "another_s3_manager.s3_client",
        "another_s3_manager.main",
        "another_s3_manager.mcp_server",
        "fastapi",
        "boto3",
    } <= set(pure["forbidden_modules"])
    assert "another_s3_manager.storage" in contracts["access-no-adapters"]["forbidden_modules"]
    assert "another_s3_manager.storage" in contracts["access-api-only"]["source_modules"]
    assert "another_s3_manager.storage" in contracts["storage-no-adapters"]["source_modules"]
    assert not pure.get("ignore_imports") and not contracts["storage-api-only"].get("ignore_imports")


def test_storage_public_api_declares_its_exports():
    from another_s3_manager import storage

    assert storage.__all__
    for name in storage.__all__:
        assert hasattr(storage, name), name
