import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.routes import auth, events, ml, monitoring, network
from app.core.config import get_settings
from app.core.limiter import limiter
from app.core.logging import configure_logging

logger = logging.getLogger(__name__)

_DOCS_CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "frame-ancestors 'none'"
)
_API_CSP = "default-src 'none'; frame-ancestors 'none'"
_DOC_PATHS = ("/docs", "/redoc")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        headers = response.headers
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-Frame-Options"] = "DENY"
        headers["Referrer-Policy"] = "no-referrer"
        headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        headers["Content-Security-Policy"] = _DOCS_CSP if request.url.path.startswith(_DOC_PATHS) else _API_CSP
        if request.url.path.startswith("/api"):
            headers["Cache-Control"] = "no-store"
        if get_settings().is_production:
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


async def _unhandled_error(request: Request, exc: Exception) -> JSONResponse:
    # Details go to the server log only; the client never sees stack traces.
    logger.error("Unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__, exc_info=exc)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging()

    app = FastAPI(
        title="AiTM Sentinel API",
        version="0.3.0",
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

    @app.get("/api/health", tags=["System"])
    def health():
        return {"status": "ok", "environment": settings.app_env}

    return app


app = create_app()
