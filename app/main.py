"""FastAPI entrypoint for SecFlow Analyzer."""

from __future__ import annotations

import logging
import sys
import time
import uuid
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes_auth import router as auth_router
from app.api.routes_dataset import router as dataset_router
from app.api.routes_scan import router as scan_router
from app.config import get_settings
from app.db.migrations import init_db
from app.db.session import db_session

STATIC_DIR = Path(__file__).parent / "static"

_RATE_WINDOWS: dict[str, deque[float]] = defaultdict(deque)


def _configure_logging() -> None:
    settings = get_settings()
    stream = sys.stderr if settings.log_to_stderr else sys.stdout
    logging.basicConfig(
        level=logging.INFO,
        format='{"time":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}',
        stream=stream,
        force=True,
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite schema and runtime directories on startup."""
    _configure_logging()
    init_db()
    yield


app = FastAPI(
    title="SecFlow Analyzer",
    version="0.1.0",
    description="Real-time architecture- and execution-flow-aware security vulnerability analyzer",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_and_rate_limit_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Attach request ID, enforce sliding-window rate limits, and set security headers."""
    settings = get_settings()
    request_id = f"req_{uuid.uuid4().hex[:12]}"
    request.state.request_id = request_id

    client_key = request.headers.get("x-api-key") or (
        request.client.host if request.client else "unknown"
    )
    if request.url.path.startswith("/v1/"):
        now = time.monotonic()
        window = _RATE_WINDOWS[client_key]
        while window and now - window[0] > 60.0:
            window.popleft()
        if len(window) >= settings.rate_limit_requests_per_minute:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={"Retry-After": "60"},
                content={
                    "error": {
                        "code": "RATE_LIMIT_EXCEEDED",
                        "message": "Rate limit exceeded. Try again shortly.",
                        "request_id": request_id,
                    }
                },
            )
        window.append(now)

    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
    )
    return response


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    """Wrap HTTPException in uniform error envelope."""
    req_id = getattr(request.state, "request_id", f"req_{uuid.uuid4().hex[:12]}")
    code_map = {
        400: "BAD_REQUEST",
        401: "UNAUTHORIZED",
        403: "FORBIDDEN",
        404: "NOT_FOUND",
        409: "CONFLICT",
        413: "PAYLOAD_TOO_LARGE",
        422: "VALIDATION_ERROR",
        429: "RATE_LIMIT_EXCEEDED",
        504: "SCAN_TIMEOUT",
    }
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": code_map.get(exc.status_code, "HTTP_ERROR"),
                "message": str(exc.detail),
                "request_id": req_id,
            }
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Wrap Pydantic/FastAPI validation errors uniformly."""
    req_id = getattr(request.state, "request_id", f"req_{uuid.uuid4().hex[:12]}")
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={
            "error": {
                "code": "VALIDATION_ERROR",
                "message": "; ".join(err.get("msg", "Invalid input") for err in exc.errors()),
                "request_id": req_id,
            }
        },
    )


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    """Liveness probe."""
    return {"status": "ok"}


@app.get("/readyz")
async def readyz() -> dict[str, str]:
    """Readiness probe verifying SQLite database connectivity."""
    with db_session() as conn:
        conn.execute("SELECT 1").fetchone()
    return {"status": "ready"}


app.include_router(auth_router)
app.include_router(scan_router)
app.include_router(dataset_router)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
async def serve_web_ui() -> FileResponse:
    """Serve lightweight built-in web workspace."""
    return FileResponse(STATIC_DIR / "index.html")


def run_cli() -> None:
    """Entrypoint script for running the FastAPI server."""
    settings = get_settings()
    uvicorn.run("app.main:app", host=settings.host, port=settings.port, reload=False)
