import threading
import time
from collections import defaultdict, deque
from typing import Callable

from fastapi import HTTPException, Request

from database import SessionLocal


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter.

    Note: Suitable for single-process deployments. For multi-worker or
    distributed production deployments, replace with a shared Redis store.
    """

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, max_requests: int, window_seconds: int = 60) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - bucket[0])))
                raise HTTPException(
                    status_code=429,
                    detail="Too many requests. Please try again later.",
                    headers={"Retry-After": str(retry_after)},
                )
            bucket.append(now)


rate_limiter = InMemoryRateLimiter()


def rate_limit_by_ip(scope: str, max_requests: int, window_seconds: int = 60) -> Callable:
    def _dependency(request: Request) -> None:
        client_host = request.client.host if request.client else "unknown"
        rate_limiter.check(f"{scope}:ip:{client_host}", max_requests, window_seconds)

    return _dependency
