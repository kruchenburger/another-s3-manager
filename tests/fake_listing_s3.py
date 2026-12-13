"""A ListObjectsV2 fake that honours MaxKeys and ContinuationToken like real S3.

Keys are served in sorted order; folder markers count toward MaxKeys exactly as on S3.
"""

import datetime

_DT = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)


class ListingS3:
    def __init__(self, keys):
        self.keys = sorted(keys)
        self.calls: list[dict] = []

    def list_objects_v2(self, Bucket, Prefix="", MaxKeys=1000, ContinuationToken=None, **_):
        self.calls.append({"MaxKeys": MaxKeys, "ContinuationToken": ContinuationToken})
        assert 1 <= MaxKeys <= 1000, MaxKeys
        matching = [k for k in self.keys if k.startswith(Prefix)]
        start = int(ContinuationToken.removeprefix("T")) if ContinuationToken else 0
        page = matching[start : start + MaxKeys]
        end = start + len(page)
        resp = {
            "Contents": [{"Key": k, "Size": 0 if k.endswith("/") else 1, "LastModified": _DT} for k in page],
            "KeyCount": len(page),
            "IsTruncated": end < len(matching),
        }
        if resp["IsTruncated"]:
            resp["NextContinuationToken"] = f"T{end}"
        return resp


def walk(list_page, limit):
    """Follow next_continuation_token until the listing ends; return every key and each page."""
    keys: list[str] = []
    pages: list[dict] = []
    token = None
    while True:
        page = list_page(max_keys=limit, continuation_token=token)
        pages.append(page)
        keys.extend(f["key"] for f in page["files"])
        if not page["is_truncated"]:
            return keys, pages
        token = page["next_continuation_token"]
        assert token, "a truncated page must carry a continuation token"
