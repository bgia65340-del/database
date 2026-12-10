"""Async sliding-window rate limiter & per-user/global concurrency guards.

Designed for low memory overhead with bounded key eviction so malicious traffic
cannot exhaust Render Free RAM via cardinality explosion.
"""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from typing import AsyncIterator, Deque, Dict, Tuple


class SlidingWindowRateLimiter:
    def __init__(self, max_keys: int = 10000) -> None:
        self._max_keys = max_keys
        self._buckets: OrderedDict[str, Deque[float]] = OrderedDict()
        self._lock = asyncio.Lock()

    async def allow(self, key: str, limit: int, window_seconds: float) -> Tuple[bool, int, float]:
        """Check and record one hit.

        Returns (allowed, remaining, retry_after_seconds).
        """
        if limit <= 0:
            return False, 0, window_seconds
        now = time.monotonic()
        cutoff = now - window_seconds
        async with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                if len(self._buckets) >= self._max_keys:
                    self._buckets.popitem(last=False)
                dq = deque()
                self._buckets[key] = dq
            else:
                self._buckets.move_to_end(key)

            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= limit:
                retry_after = max(0.05, dq[0] + window_seconds - now)
                return False, 0, retry_after

            dq.append(now)
            remaining = max(0, limit - len(dq))
            return True, remaining, 0.0

    async def clear(self) -> None:
        async with self._lock:
            self._buckets.clear()


class ConcurrencyGuard:
    """Caps global and per-user simultaneous database queries."""

    def __init__(self, global_limit: int = 40, per_user_limit: int = 6) -> None:
        self._global_sem = asyncio.Semaphore(global_limit)
        self._per_user_limit = per_user_limit
        self._user_counts: Dict[str, int] = {}
        self._lock = asyncio.Lock()

    @asynccontextmanager
    async def acquire(self, user_id: str, timeout: float = 2.0) -> AsyncIterator[bool]:
        acquired_global = False
        acquired_user = False
        try:
            try:
                await asyncio.wait_for(self._global_sem.acquire(), timeout=timeout)
                acquired_global = True
            except asyncio.TimeoutError:
                yield False
                return

            async with self._lock:
                cur = self._user_counts.get(user_id, 0)
                if cur >= self._per_user_limit:
                    yield False
                    return
                self._user_counts[user_id] = cur + 1
                acquired_user = True

            yield True
        finally:
            if acquired_user:
                async with self._lock:
                    cur = self._user_counts.get(user_id, 1) - 1
                    if cur <= 0:
                        self._user_counts.pop(user_id, None)
                    else:
                        self._user_counts[user_id] = cur
            if acquired_global:
                self._global_sem.release()
