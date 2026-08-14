"""
Caching primitives for the enrichment layer.

Why this file exists at all
---------------------------
The fast path must answer in milliseconds, but CTI answers take 200-2000ms and
are rate-limited. The only way to serve CTI data quickly is to have looked it
up already. So the cache is not an optimisation here — it is the mechanism that
makes CTI usable in a browser extension.

Three behaviours that are easy to omit and expensive to omit
------------------------------------------------------------

**Negative caching.** A lookup that returns "nothing known" costs exactly as
much as one that returns data. Without caching the misses, an unknown domain
re-queries every provider on every page load. Negative results get a shorter
TTL than positive ones, because "unknown" is more likely to become "known" than
the reverse.

**In-flight deduplication.** A browser fires many requests at once. Twenty tabs
opening the same uncached domain will, without dedup, launch twenty identical
WHOIS lookups and burn a rate-limit budget twenty times over for one answer.
This is the classic cache stampede.

**Stale-while-revalidate.** When an entry expires, returning the stale value
immediately and refreshing in the background beats blocking the caller. A
five-minute-old WHOIS record is far better than a 2000ms stall.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

T = TypeVar("T")


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    stale_hits: int = 0
    negative_hits: int = 0
    evictions: int = 0
    expirations: int = 0

    @property
    def hit_rate(self) -> float:
        total = self.hits + self.stale_hits + self.misses
        return (self.hits + self.stale_hits) / total if total else 0.0

    def as_dict(self) -> dict:
        return {**self.__dict__, "hit_rate": round(self.hit_rate, 4)}


@dataclass
class CacheEntry(Generic[T]):
    value: T
    expires_at: float
    stale_until: float
    is_negative: bool = False
    created_at: float = field(default_factory=time.monotonic)

    def state(self, now: float) -> str:
        if now < self.expires_at:
            return "fresh"
        if now < self.stale_until:
            return "stale"
        return "expired"


class TTLCache(Generic[T]):
    """Thread-safe LRU + TTL cache with negative caching and stale serving.

    Bounded by ``maxsize`` on purpose: an unbounded cache keyed by domain is a
    memory leak with a slow fuse, and the key space here is attacker-controlled
    (anyone can make you look up a domain you have never seen).
    """

    def __init__(
        self,
        maxsize: int = 50_000,
        ttl: float = 3600.0,
        negative_ttl: float = 300.0,
        stale_grace: float = 600.0,
    ) -> None:
        self.maxsize = maxsize
        self.ttl = ttl
        self.negative_ttl = negative_ttl
        self.stale_grace = stale_grace
        self._data: OrderedDict[str, CacheEntry[T]] = OrderedDict()
        self._lock = threading.RLock()
        self.stats = CacheStats()

    def get(self, key: str, allow_stale: bool = True) -> tuple[T | None, str]:
        """Return ``(value, state)`` where state is fresh/stale/miss.

        The caller needs the state, not just the value: a stale hit should be
        returned to the user *and* trigger a background refresh, which a bare
        ``value`` cannot express.
        """
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                self.stats.misses += 1
                return None, "miss"

            state = entry.state(now)
            if state == "expired":
                del self._data[key]
                self.stats.expirations += 1
                self.stats.misses += 1
                return None, "miss"

            self._data.move_to_end(key)
            if state == "fresh":
                self.stats.hits += 1
                if entry.is_negative:
                    self.stats.negative_hits += 1
                return entry.value, "fresh"

            if not allow_stale:
                self.stats.misses += 1
                return None, "miss"
            self.stats.stale_hits += 1
            return entry.value, "stale"

    def set(self, key: str, value: T, *, negative: bool = False,
            ttl: float | None = None) -> None:
        now = time.monotonic()
        effective = ttl if ttl is not None else (
            self.negative_ttl if negative else self.ttl
        )
        with self._lock:
            self._data[key] = CacheEntry(
                value=value,
                expires_at=now + effective,
                stale_until=now + effective + self.stale_grace,
                is_negative=negative,
            )
            self._data.move_to_end(key)
            while len(self._data) > self.maxsize:
                self._data.popitem(last=False)
                self.stats.evictions += 1

    def invalidate(self, key: str) -> bool:
        with self._lock:
            return self._data.pop(key, None) is not None

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def __contains__(self, key: str) -> bool:
        value, state = self.get(key, allow_stale=True)
        return state != "miss"


class InFlightRegistry:
    """Ensures only one worker performs any given lookup at a time.

    ``claim`` returns True for exactly one caller per key; everyone else gets
    False and should serve stale data or a pending status rather than launching
    a duplicate lookup. This is what prevents a cache stampede from spending a
    4-request-per-minute budget on a single domain.
    """

    def __init__(self) -> None:
        self._active: set[str] = set()
        self._lock = threading.Lock()

    def claim(self, key: str) -> bool:
        with self._lock:
            if key in self._active:
                return False
            self._active.add(key)
            return True

    def release(self, key: str) -> None:
        with self._lock:
            self._active.discard(key)

    def is_active(self, key: str) -> bool:
        with self._lock:
            return key in self._active

    def __len__(self) -> int:
        with self._lock:
            return len(self._active)


class TokenBucket:
    """Rate limiter for provider APIs (VirusTotal free tier: 4 requests/min).

    Refills continuously rather than in fixed windows, so a burst at a window
    boundary cannot spend two windows' budget at once. ``try_acquire`` never
    blocks — in the enrichment path, being denied is a normal outcome that
    means "skip this provider and record it as unavailable", not an error.
    """

    def __init__(self, rate_per_minute: float, burst: int | None = None) -> None:
        self.rate = rate_per_minute / 60.0          # tokens per second
        self.capacity = float(burst if burst is not None else max(1, rate_per_minute))
        self._tokens = self.capacity
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        now = time.monotonic()
        self._tokens = min(self.capacity, self._tokens + (now - self._last) * self.rate)
        self._last = now

    def try_acquire(self, tokens: float = 1.0) -> bool:
        with self._lock:
            self._refill()
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True
            return False

    def available(self) -> float:
        with self._lock:
            self._refill()
            return self._tokens

    def wait_time(self, tokens: float = 1.0) -> float:
        """Seconds until ``tokens`` become available (0 if already)."""
        with self._lock:
            self._refill()
            if self._tokens >= tokens:
                return 0.0
            return (tokens - self._tokens) / self.rate if self.rate > 0 else float("inf")
