"""HTTP middleware: request correlation, access logging and rate limiting."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import deque
from typing import Callable, Deque

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

logger = logging.getLogger("bodyguard.access")

REQUEST_ID_HEADER = "X-Request-ID"
PROCESS_TIME_HEADER = "X-Process-Time-Ms"
UNLIMITED_PATHS = frozenset({"/health", "/openapi.json", "/docs", "/redoc"})


class SlidingWindowRateLimiter:
    """In-process per-key sliding window limiter (thread-safe)."""

    def __init__(self, limit_per_minute: int, window_s: float = 60.0) -> None:
        self.limit = limit_per_minute
        self.window_s = window_s
        self._hits: dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        if self.limit <= 0:
            return True, self.limit
        now = time.monotonic()
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            cutoff = now - self.window_s
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False, max(0, self.limit - len(bucket))
            bucket.append(now)
            return True, self.limit - len(bucket)


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Adds ``X-Request-ID``, logs one JSON line per request, enforces the quota."""

    def __init__(self, app, rate_limit_per_min: int = 120, service: str = "ai-agent-bodyguard") -> None:
        super().__init__(app)
        self.limiter = SlidingWindowRateLimiter(rate_limit_per_min)
        self.service = service

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = request.headers.get(REQUEST_ID_HEADER) or f"req_{uuid.uuid4().hex[:12]}"
        request.state.request_id = request_id
        started = time.perf_counter()

        client_key = request.client.host if request.client else "unknown"
        if request.url.path not in UNLIMITED_PATHS:
            allowed, remaining = self.limiter.allow(client_key)
            if not allowed:
                latency_ms = round((time.perf_counter() - started) * 1000, 3)
                self._log(request, request_id, 429, latency_ms, client_key, note="rate_limited")
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": "Rate limit exceeded. Retry in a moment.",
                        "request_id": request_id,
                    },
                    headers={
                        REQUEST_ID_HEADER: request_id,
                        PROCESS_TIME_HEADER: f"{latency_ms:.3f}",
                        "Retry-After": "60",
                    },
                )
        else:
            remaining = -1

        try:
            response = await call_next(request)
        except Exception:  # noqa: BLE001 - log then re-raise for the error handler
            latency_ms = round((time.perf_counter() - started) * 1000, 3)
            self._log(request, request_id, 500, latency_ms, client_key, note="unhandled_exception")
            raise

        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        response.headers[REQUEST_ID_HEADER] = request_id
        response.headers[PROCESS_TIME_HEADER] = f"{latency_ms:.3f}"
        if remaining >= 0:
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        self._log(request, request_id, response.status_code, latency_ms, client_key)
        return response

    def _log(
        self,
        request: Request,
        request_id: str,
        status: int,
        latency_ms: float,
        client_key: str,
        note: str | None = None,
    ) -> None:
        level = logging.WARNING if status >= 500 else logging.INFO
        logger.log(
            level,
            "http_request",
            extra={
                "service": self.service,
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status": status,
                "latency_ms": latency_ms,
                "client": client_key,
                "note": note,
            },
        )
