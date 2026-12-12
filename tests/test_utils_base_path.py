"""The one syntax rule for the sub-path ASM is served under (ASM-86, utils.normalize_base_path)."""

import pytest

from another_s3_manager.utils import RESERVED_BASE_SEGMENTS, normalize_base_path


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", ""),
        ("   ", ""),
        ("/", ""),
        (" / ", ""),
        ("teamx", "/teamx"),
        ("/teamx", "/teamx"),
        ("/teamx/", "/teamx"),
        (" teamx/ ", "/teamx"),
        ("/a/b", "/a/b"),
        ("a/b/", "/a/b"),
        ("/Team_X.v2~-", "/Team_X.v2~-"),
        ("/s3/api", "/s3/api"),  # only the FIRST segment must not collide
    ],
)
def test_normalization(raw, expected):
    assert normalize_base_path(raw) == expected


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("https://host/teamx", "not a URL"),
        ("//host/teamx", "not a URL"),
        ("//", "not a URL"),
        ("/teamx?x=1", "query or fragment"),
        ("/teamx#top", "query or fragment"),
        ("/a//b", "empty"),
        ("/teamx//", "empty"),
        ("/.", "'.'"),
        ("/a/./b", "'.'"),
        ("/..", "'..'"),
        ("/a/../b", "'..'"),
        ("/team%2Fx", "letters, digits"),
        ("/team x", "letters, digits"),
        ("/tëam", "letters, digits"),
        ("/team:x", "letters, digits"),
        ("/" + "a" * 256, "at most 256"),
    ],
)
def test_refusals_carry_a_reason(raw, reason):
    with pytest.raises(ValueError, match=reason):
        normalize_base_path(raw)


def test_exactly_256_characters_is_accepted():
    path = "/" + "a" * 255
    assert normalize_base_path(path) == path


@pytest.mark.parametrize("segment", sorted(RESERVED_BASE_SEGMENTS))
def test_reserved_first_segment_refused(segment):
    for raw in (segment, f"/{segment}", f"/{segment}/team", f"/{segment.upper()}"):
        with pytest.raises(ValueError, match="ASM serves that path itself"):
            normalize_base_path(raw)


def test_reason_never_names_the_variable():
    # The caller (config.resolve_base_path) names BASE_PATH or ROOT_URL.
    with pytest.raises(ValueError) as caught:
        normalize_base_path("/api")
    assert "BASE_PATH" not in str(caught.value) and "ROOT_URL" not in str(caught.value)
