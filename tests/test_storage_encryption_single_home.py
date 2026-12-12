"""SSE request parameters have one home: storage/encryption.py (ASM-85, spec 2.4)."""

from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "another_s3_manager"
NAMES = ("ServerSideEncryption", "SSECustomer", "SSEKMSKeyId")


def offenders(root: Path) -> list[str]:
    found = []
    for path in sorted(root.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        found.extend(f"{path.relative_to(root).as_posix()}: {name}" for name in NAMES if name in text)
    return found


def test_only_storage_encryption_names_sse_parameters():
    assert {entry.split(":")[0] for entry in offenders(PACKAGE)} == {"storage/encryption.py"}


def test_guard_sees_a_planted_parameter(tmp_path):
    (tmp_path / "adapter.py").write_text('client.put_object(SSEKMSKeyId="x")\n', encoding="utf-8")
    assert offenders(tmp_path) == ["adapter.py: SSEKMSKeyId"]
