"""Listing pagination rule of the Storage context (pure).

A chunked listing collects up to ``limit`` entries over several ListObjectsV2 requests.
Each request asks for at most the remaining budget, so every page S3 returns is consumed
whole and S3's own ``NextContinuationToken`` is always a correct resume point: no entry
past the chunk boundary is fetched and then dropped.
"""

from dataclasses import dataclass

# S3's own per-request ceiling for ListObjectsV2 ``MaxKeys``.
S3_MAX_PAGE_SIZE = 1000


def remaining_page_size(limit: int, collected: int, max_page: int = S3_MAX_PAGE_SIZE) -> int:
    """``MaxKeys`` for the next request: the remaining budget, capped by ``max_page`` (never below 0)."""
    return max(0, min(max_page, limit - collected))


@dataclass(frozen=True)
class PageContinuation:
    """What to do after a fully consumed S3 page.

    ``done``: stop requesting. ``is_truncated``: S3 has more entries after this page.
    ``next_token``: S3's ``NextContinuationToken`` to resume from (``None`` when nothing is left).
    """

    done: bool
    is_truncated: bool
    next_token: str | None


def page_continuation(
    *,
    s3_truncated: bool,
    s3_next_token: str | None,
    collected: int,
    limit: int,
    out_of_requests: bool = False,
) -> PageContinuation:
    """Decide whether to request another page after consuming one whole.

    The listing is truncated iff S3 said so; the resume token is S3's own. Collection stops
    when S3 has nothing more, the budget is filled, or the caller's request bound is reached.
    """
    if not s3_truncated:
        return PageContinuation(done=True, is_truncated=False, next_token=None)
    token = s3_next_token or None
    done = collected >= limit or out_of_requests or token is None
    return PageContinuation(done=done, is_truncated=True, next_token=token)
