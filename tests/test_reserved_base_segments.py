"""Keep RESERVED_BASE_SEGMENTS complete: a base path must never shadow a path ASM serves itself.

ASM accepts requests with and without the base path (ASM-86), so a base whose first segment
equals one of ASM's own first segments would make /<segment>/... ambiguous.
"""

import re
from pathlib import Path

from another_s3_manager.utils import RESERVED_BASE_SEGMENTS

ROOT = Path(__file__).resolve().parents[1]


def _first_segment(path: str) -> str | None:
    segment = path.lstrip("/").split("/", 1)[0]
    return segment if segment and not segment.startswith("{") and segment != "*" else None


def test_every_fastapi_route_first_segment_is_reserved(app_client):
    import another_s3_manager.main as main

    segments = {_first_segment(route.path) for route in main.app.routes} - {None}
    assert {"api", "mcp", "health", "metrics", "docs", "redoc", "openapi.json"} <= segments
    assert segments <= RESERVED_BASE_SEGMENTS, segments - RESERVED_BASE_SEGMENTS


def test_every_spa_router_top_level_path_is_reserved():
    source = (ROOT / "frontend" / "src" / "app" / "router.tsx").read_text(encoding="utf-8")
    segments = {_first_segment(path) for path in re.findall(r'path:\s*"(/[^"]*)"', source)} - {None}
    assert {"login", "r", "admin", "change-password", "api-tokens"} <= segments
    assert segments <= RESERVED_BASE_SEGMENTS, segments - RESERVED_BASE_SEGMENTS


def test_every_public_file_and_the_assets_dir_are_reserved():
    entries = {p.name for p in (ROOT / "frontend" / "public").iterdir()}
    assert entries, "frontend/public has entries"
    # Vite emits the bundle under assets/ (build.assetsDir default).
    assert entries | {"assets"} <= RESERVED_BASE_SEGMENTS, entries - RESERVED_BASE_SEGMENTS
