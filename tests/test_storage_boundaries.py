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
    assert {"another_s3_manager.cli", "another_s3_manager.schema"} <= set(contract["source_modules"])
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


def test_adapters_reach_the_s3_client_only_through_the_storage_service():
    contracts = _contracts()
    contract = contracts["adapters-use-storage-service"]
    adapters = set(contracts["adapters-independent"]["modules"])
    assert "another_s3_manager.cli" in adapters
    for name in ("storage-package-pure", "storage-no-adapters"):
        assert "another_s3_manager.cli" in contracts[name]["forbidden_modules"]
    assert set(contract["source_modules"]) == adapters
    assert contract["forbidden_modules"] == ["another_s3_manager.s3_client"]
    assert not contract.get("ignore_imports")
    assert "another_s3_manager.storage_service" in contracts["storage-no-adapters"]["source_modules"]


def test_storage_service_declares_its_exports():
    from another_s3_manager import s3_client, storage_service

    assert storage_service.__all__
    for name in storage_service.__all__:
        assert callable(getattr(storage_service, name)), name
        # Each operation is still a facade over the S3 client function it is named after.
        target = "_validate_bucket_access" if name == "validate_bucket_access" else name
        assert callable(getattr(s3_client, target)), name


def test_storage_service_forwards_the_call_unchanged_to_the_s3_client(monkeypatch):
    from another_s3_manager import s3_client, storage_service

    seen = []

    def fake(*args, **kwargs):
        seen.append((args, kwargs))
        return "result"

    monkeypatch.setattr(s3_client, "list_objects_recursive_for_role", fake)
    monkeypatch.setattr(s3_client, "_validate_bucket_access", fake)
    assert storage_service.list_objects_recursive_for_role("r", "b", "p", {}, max_keys=5) == "result"
    assert storage_service.validate_bucket_access("r", "b", {}) == "result"
    assert seen == [(("r", "b", "p", {}), {"max_keys": 5}), (("r", "b", {}), {})]
