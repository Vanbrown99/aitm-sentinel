import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.routes import auth, events, lab, live, ml, monitoring, network, reports, system, threats
from app.core.config import PROJECT_ROOT, get_settings
from app.core.limiter import limiter
from app.core.logging import configure_logging
from app.services.realtime import hub

logger = logging.getLogger(__name__)

FRONTEND_DIR = PROJECT_ROOT / "frontend"

_DOCS_CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "frame-ancestors 'none'"
)
# Dashboard: no inline scripts or styles. The only third-party script is Chart.js from jsDelivr, pinned by version
# and by Subresource Integrity hash in index.html. connect-src 'self' covers the same-origin REST API and WebSocket.
_APP_CSP = (
    "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
_API_CSP = "default-src 'none'; frame-ancestors 'none'"
_DOC_PATHS = ("/docs", "/redoc")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        headers = response.headers
        path = request.url.path
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-Frame-Options"] = "DENY"
        headers["Referrer-Policy"] = "no-referrer"
        headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if path.startswith(_DOC_PATHS):
            headers["Content-Security-Policy"] = _DOCS_CSP
        elif path.startswith("/app"):
            headers["Content-Security-Policy"] = _APP_CSP
            headers["Cache-Control"] = "no-cache"
        else:
            headers["Content-Security-Policy"] = _API_CSP
        if path.startswith("/api"):
            headers["Cache-Control"] = "no-store"
        if get_settings().is_production:
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


async def _unhandled_error(request: Request, exc: Exception) -> JSONResponse:
    # Details go to the server log only; the client never sees stack traces.
    logger.error("Unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__, exc_info=exc)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


@asynccontextmanager
async def lifespan(_: FastAPI):
    hub.attach(asyncio.get_running_loop())  # lets worker threads publish live updates
    yield
    hub.loop = None


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging()

    app = FastAPI(
        title="AiTM Sentinel API",
        version="0.10.0",
        lifespan=lifespan,
        description=(
            "Explainable AiTM-suspicion detection platform. Risk scores are indicators of suspicion, "
            "not proof of attack. Events flagged `is_simulated` come from the controlled lab."
        ),
    )
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    app.add_exception_handler(Exception, _unhandled_error)

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,  # tokens travel in the Authorization header, not cookies
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["Authorization", "Content-Type"],
    )

    app.include_router(auth.router)
    app.include_router(events.router)
    app.include_router(ml.router)
    app.include_router(network.router)
    app.include_router(monitoring.dashboard_router)
    app.include_router(monitoring.detection_router)
    app.include_router(monitoring.alerts_router)
    app.include_router(monitoring.investigations_router)
    app.include_router(threats.router)
    app.include_router(lab.router)
    app.include_router(reports.router)
    app.include_router(system.router)
    app.include_router(live.router)

    @app.get("/api/health", tags=["System"])
    def health():
        return {"status": "ok", "environment": settings.app_env}

    if FRONTEND_DIR.is_dir():
        @app.get("/", include_in_schema=False)
        def root():
            return RedirectResponse("/app/")

        app.mount("/app", StaticFiles(directory=FRONTEND_DIR, html=True), name="dashboard")

    return app


app = create_app()
