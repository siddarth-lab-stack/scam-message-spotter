from __future__ import annotations

import logging
import os
import time
from collections import defaultdict, deque
from pathlib import Path
from threading import Lock
from typing import Deque

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.pipeline import AnalysisPipeline
from app.schemas import AnalyzeRequest, AnalyzeResponse, HealthResponse

logger = logging.getLogger("scam_spotter")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

BASE_DIR = Path(__file__).resolve().parent.parent
RULES_PATH = Path(os.environ.get("RULES_PATH", str(BASE_DIR / "config" / "rules.yaml")))
DOMAINS_PATH = Path(os.environ.get("DOMAINS_PATH", str(BASE_DIR / "config" / "domains.yaml")))


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, Deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limit_rpm = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "60"))
rate_limiter = SlidingWindowRateLimiter(max_requests=rate_limit_rpm, window_seconds=60)

pipeline = AnalysisPipeline(rules_path=RULES_PATH, domains_path=DOMAINS_PATH)

app = FastAPI(
    title="Scam Message Spotter",
    version="1.0.0",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next) -> Response:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'"
    )
    return response


@app.exception_handler(Exception)
async def safe_internal_error_handler(request: Request, exc: Exception) -> JSONResponse:
    # Never log request body or message text (PRV-01); never return Safe on error (NFR-08).
    logger.error("Unhandled internal error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"detail": "Unable to analyze the message right now. Do not act on it until verified."},
    )


@app.get("/api/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        rules_version=pipeline.rule_engine.version,
        model_version=pipeline.model_version,
    )


WEB_DIR = BASE_DIR / "web"
if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze(payload: AnalyzeRequest, request: Request) -> AnalyzeResponse:
    client_ip = request.client.host if request.client else "unknown"
    if not rate_limiter.allow(client_ip):
        raise HTTPException(
            status_code=429,
            detail="Too many requests. Please wait a minute and try again.",
        )

    result = pipeline.analyze(payload)
    logger.info(
        "Analyzed message: status=%s score=%d rules=%s model=%s",
        result.status,
        result.risk_score,
        result.engine["rules"],
        result.engine["model"],
    )
    return result
