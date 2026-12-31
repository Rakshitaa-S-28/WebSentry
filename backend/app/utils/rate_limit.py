"""Lightweight in-memory sliding-window rate limiter (zero Redis required).

Designed for single-process FastAPI deployments (local / academic project).
Multi-worker production deployments should swap this backend for a shared store.
"""

from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque


class RateLimitExceededError(RuntimeError):
    """Raised when a caller exceeds their configured request quota."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(
            f"Rate limit exceeded. Please retry after {retry_after_seconds} seconds."
        )
        self.retry_after_seconds = retry_after_seconds


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window rate limiter."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, *, max_requests: int | None = None) -> None:
        """Record a hit for ``key`` or raise ``RateLimitExceededError``."""
        limit = max_requests if max_requests is not None else self._max_requests
        now = time.monotonic()
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, math.ceil(self._window_seconds - (now - bucket[0])))
                raise RateLimitExceededError(retry_after)
            bucket.append(now)

    def reset(self) -> None:
        """Clear all recorded hits (useful for unit tests)."""
        with self._lock:
            self._hits.clear()


assessment_rate_limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60)
