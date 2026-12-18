"""Per-minute request limits for the anonymous OAuth endpoints (spec 6.1, S6).

Keys are the client IP (`scope["client"]` after uvicorn applies FORWARDED_ALLOW_IPS) and,
for the token endpoint, the `client_id`. Behind an unconfigured proxy every request shares
the proxy's IP, so these act as global caps; they refuse and never evict pending requests.
At most 10,000 keys are tracked; the least recently used window is forgotten first.
"""

import threading
import time
from collections import OrderedDict

AUTHORIZE_PER_MINUTE = 30
TOKEN_PER_MINUTE = 60
# The token endpoint also counts per IP alone: `client_id` is attacker-chosen, so a key of
# client_id+IP alone would hand every made-up id a fresh budget.
TOKEN_PER_IP_PER_MINUTE = 120
REVOKE_PER_MINUTE = 60
MAX_KEYS = 10_000


class RateLimiter:
    def __init__(self, limit: int, window: float = 60.0, clock=time.monotonic) -> None:
        self.limit, self.window, self._clock = limit, window, clock
        self._hits: "OrderedDict[str, list[float]]" = OrderedDict()
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        hits = [t for t in self._hits.pop(key, []) if now - t < self.window]
        self._hits[key] = hits
        while len(self._hits) > MAX_KEYS:
            self._hits.popitem(last=False)
        return hits

    def allow(self, key: str) -> bool:
        """Count one request; False (refuse) when the key already used its budget this minute."""
        with self._lock:
            now = self._clock()
            hits = self._recent(key, now)
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True

    def penalize(self, key: str) -> None:
        """Count a failed code or PKCE attempt once more (it costs double)."""
        with self._lock:
            now = self._clock()
            self._recent(key, now).append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


authorize_limiter = RateLimiter(AUTHORIZE_PER_MINUTE)
token_limiter = RateLimiter(TOKEN_PER_MINUTE)
token_ip_limiter = RateLimiter(TOKEN_PER_IP_PER_MINUTE)
revoke_limiter = RateLimiter(REVOKE_PER_MINUTE)
