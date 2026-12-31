"""In-process sliding-window rate limits and login lockout."""

from __future__ import annotations

import ipaddress
import time
from collections import defaultdict, deque

from fastapi import Request

MAX_TRACKED_KEYS = 10_000


def client_ip(request: Request) -> str:
    """Key that rate limits use for one visitor. An IPv6 visitor controls a whole /64."""
    host = request.client.host if request.client and request.client.host else "unknown"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is None:
        return str(ipaddress.ip_network((address, 64), strict=False))
    return host


class SlidingWindow:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def count(self, key: str, window_seconds: float, now: float | None = None) -> int:
        stamp = time.monotonic() if now is None else now
        bucket = self._hits[key]
        cutoff = stamp - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        return len(bucket)

    def hit(self, key: str, window_seconds: float, now: float | None = None) -> int:
        stamp = time.monotonic() if now is None else now
        if len(self._hits) >= MAX_TRACKED_KEYS:
            for known in list(self._hits):
                if not self.count(known, window_seconds, stamp):
                    del self._hits[known]
        self.count(key, window_seconds, stamp)
        self._hits[key].append(stamp)
        return len(self._hits[key])

    def clear(self, key: str | None = None) -> None:
        if key is None:
            self._hits.clear()
        else:
            self._hits.pop(key, None)


class LoginGuard:
    """Rate-limit sign-in attempts by IP, with lockout and progressive delay.

    The global limit refuses attempts only when global_blocks is set. Otherwise anyone could
    keep the admin out by sending wrong passwords, so it only slows attempts down.
    """

    def __init__(
        self,
        ip_limit: int,
        global_limit: int,
        window_seconds: int,
        lockout_failures: int,
        lockout_seconds: int,
        delay_base: float,
        global_blocks: bool = False,
    ) -> None:
        self.ip_limit = ip_limit
        self.global_limit = global_limit
        self.window_seconds = window_seconds
        self.lockout_failures = lockout_failures
        self.lockout_seconds = lockout_seconds
        self.delay_base = delay_base
        self.global_blocks = global_blocks
        self.attempts = SlidingWindow()
        self.failures = SlidingWindow()
        self._lockouts: dict[str, float] = {}

    def lockout_retry_after(self, ip: str) -> int | None:
        now = time.monotonic()
        locked_until = self._lockouts.get(ip)
        if locked_until is None:
            return None
        if locked_until > now:
            return max(1, int(locked_until - now))
        self._lockouts.pop(ip, None)
        return None

    def retry_after(self, ip: str) -> int | None:
        locked = self.lockout_retry_after(ip)
        if locked is not None:
            return locked
        now = time.monotonic()
        if self.attempts.count(f"ip:{ip}", self.window_seconds, now) >= self.ip_limit:
            return self.window_seconds
        if self.global_blocks and self._over_global_limit():
            return self.window_seconds
        return None

    def _over_global_limit(self) -> bool:
        return self.attempts.count("global", self.window_seconds) >= self.global_limit

    def record_attempt(self, ip: str) -> None:
        self.attempts.hit(f"ip:{ip}", self.window_seconds)
        self.attempts.hit("global", self.window_seconds)

    def failure_delay(self, ip: str) -> float:
        failures = self.failures.count(f"ip:{ip}", self.window_seconds)
        delay = self.delay_base * (2 ** (failures - 1)) if failures > 0 else 0.0
        if self._over_global_limit():
            delay = max(delay, self.delay_base * 8)
        return min(delay, 8.0)

    def record_failure(self, ip: str) -> None:
        count = self.failures.hit(f"ip:{ip}", self.window_seconds)
        self.failures.hit("global", self.window_seconds)
        if count >= self.lockout_failures:
            self._lockouts[ip] = time.monotonic() + self.lockout_seconds

    def record_success(self, ip: str) -> None:
        self.failures.clear(f"ip:{ip}")
        self._lockouts.pop(ip, None)


class FetchLimiter:
    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self.window = SlidingWindow()

    def allow(self, key: str = "cimd") -> bool:
        if self.window.count(key, self.window_seconds) >= self.limit:
            return False
        self.window.hit(key, self.window_seconds)
        return True

    def reset(self) -> None:
        self.window.clear()


class DualWindowLimiter:
    def __init__(self, ip_limit: int, global_limit: int, window_seconds: int) -> None:
        self.ip_limit = ip_limit
        self.global_limit = global_limit
        self.window_seconds = window_seconds
        self.window = SlidingWindow()

    def allow(self, ip: str) -> bool:
        if self.window.count(f"ip:{ip}", self.window_seconds) >= self.ip_limit:
            return False
        if self.window.count("global", self.window_seconds) >= self.global_limit:
            return False
        self.window.hit(f"ip:{ip}", self.window_seconds)
        self.window.hit("global", self.window_seconds)
        return True
