#!/usr/bin/env python3
"""Resolve the release the CI rollback check downgrades to.

A candidate is a ``vX.Y.Z`` tag (digits only, no suffix) that also has a
published, non-prerelease GitHub Release. Versions compare numerically; the
highest one wins, or the highest one strictly below ``--below`` when given.
``ROLLBACK_BASE=vX.Y.Z`` (environment or ``--override``) replaces the choice
when a release intentionally breaks rollback to its predecessor; that must be
recorded in the CHANGELOG.

Prints the image tag (``X.Y.Z``, without the ``v``) on stdout, or ``none``
when there is no candidate (a first release): the job then skips with a
notice. Explanations go to stderr. Stdlib only.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Iterable

# ASCII digits only: `\d` would also accept other Unicode digits.
TAG = re.compile(r"v([0-9]+)\.([0-9]+)\.([0-9]+)")
NONE = "none"


def parse_tag(tag: str) -> tuple[int, int, int] | None:
    """The numeric version of a plain release tag, or None for anything else."""
    match = TAG.fullmatch(tag.strip())
    if match is None:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def resolve(
    tags: Iterable[str],
    releases: Iterable[str],
    *,
    below: str | None = None,
    override: str | None = None,
) -> str | None:
    """Return the base version as ``X.Y.Z``, or None when nothing qualifies.

    ``releases`` holds the tag names of published non-prerelease releases; the
    caller filters drafts and prereleases out. An override must itself be a
    plain ``vX.Y.Z`` tag; it is not checked against the release list, because
    an explicit choice is the escape hatch for exactly the unusual cases.
    """
    if override:
        version = parse_tag(override)
        if version is None:
            raise ValueError("ROLLBACK_BASE must look like vX.Y.Z")
        return ".".join(map(str, version))
    limit = None
    if below:
        limit = parse_tag("v" + below.strip().removeprefix("v"))
        if limit is None:
            raise ValueError("--below must look like X.Y.Z")
    published = {name.strip() for name in releases if name.strip()}
    candidates = []
    for tag in tags:
        tag = tag.strip()
        version = parse_tag(tag)
        if version is None or tag not in published:
            continue
        if limit is not None and not version < limit:
            continue
        candidates.append(version)
    if not candidates:
        return None
    return ".".join(map(str, max(candidates)))


def _read_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8") as handle:
        return handle.read().splitlines()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tags-file", required=True, help="one git tag per line")
    parser.add_argument("--releases-file", required=True, help="published non-prerelease release tags, one per line")
    parser.add_argument("--below", help="only versions strictly below X.Y.Z")
    parser.add_argument("--override", help="vX.Y.Z; defaults to the ROLLBACK_BASE environment variable")
    args = parser.parse_args(argv)
    override = args.override or os.environ.get("ROLLBACK_BASE", "").strip() or None
    try:
        result = resolve(
            _read_lines(args.tags_file),
            _read_lines(args.releases_file),
            below=args.below,
            override=override,
        )
    except ValueError as error:
        print(f"previous_release: {error}", file=sys.stderr)
        return 2
    if override:
        print(f"previous_release: ROLLBACK_BASE={override} overrides the resolved base", file=sys.stderr)
    elif result is None:
        print("previous_release: no published release qualifies", file=sys.stderr)
    print(result or NONE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
