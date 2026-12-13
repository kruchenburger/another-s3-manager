"""Content-Disposition metadata for uploaded objects."""

import pytest

from another_s3_manager import storage


@pytest.mark.parametrize(
    "key, inline_extensions, expected",
    [
        ("report.pdf", ["pdf"], "inline"),
        ("report.PdF", ["png", "pdf"], "inline"),
        ("report.pdf", [], None),
        ("report.pdf", ["txt"], None),
        ("report.pdf", [".pdf", "PDF"], None),
        ("README", ["pdf"], None),
        ("report.pdf.", ["pdf"], None),
        (".pdf", ["pdf"], None),
        (".draft.pdf", ["pdf"], "inline"),
        ("docs.pdf/README", ["pdf"], None),
        ("docs/2026/report.PDF", ["pdf"], "inline"),
        ("archive.tar.gz", ["gz"], "inline"),
        ("archive.tar.gz", ["tar", "tar.gz"], None),
    ],
)
def test_upload_content_disposition(key, inline_extensions, expected):
    assert storage.upload_content_disposition(key, inline_extensions) == expected
