from fastapi import Depends, FastAPI, HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.auth import router as auth_router
from app.api.routes.alerts import router as alerts_router
from app.api.routes.assets import router as assets_router
from app.api.routes.background_jobs import router as background_jobs_router
from app.api.routes.chat import router as chat_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.day3_intelligence import router as day3_intelligence_router
from app.api.routes.remediations import router as remediations_router
from app.api.routes.security_events import router as security_events_router
from app.api.routes.technologies import router as technologies_router
from app.api.routes.threat_intelligence_catalog import (
    router as threat_intelligence_catalog_router,
)
from app.api.routes.threat_intelligence_correlation import (
    router as threat_intelligence_correlation_router,
)
from app.api.routes.users import router as users_router
from app.api.routes.verifications import router as verifications_router
from app.api.routes.vulnerabilities import router as vulnerabilities_router
from app.database.session import get_db
from app.middleware.rate_limit import RedisRateLimitMiddleware
from app.core.config import settings

_production = settings.APP_ENV.strip().lower() in {"production", "prod"}

app = FastAPI(
    title="CyberPulse API",
    description="Cybersecurity Intelligence Platform",
    version="1.0.0",
    docs_url=None if _production else "/docs",
    redoc_url=None if _production else "/redoc",
    openapi_url=None if _production else "/openapi.json",
)

app.add_middleware(RedisRateLimitMiddleware)


@app.middleware("http")
async def add_security_headers(request, call_next):
    """Apply defensive browser/cache headers to API and health responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()",
    )
    response.headers.setdefault("Cache-Control", "no-store")
    return response

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(assets_router)
app.include_router(technologies_router)
app.include_router(vulnerabilities_router)
app.include_router(alerts_router)
app.include_router(remediations_router)
app.include_router(verifications_router)
app.include_router(background_jobs_router)
app.include_router(chat_router)
app.include_router(dashboard_router)
app.include_router(security_events_router)
app.include_router(threat_intelligence_catalog_router)
app.include_router(threat_intelligence_correlation_router)
app.include_router(day3_intelligence_router)


@app.get("/")
def root():
    return {"message": "Welcome to CyberPulse API"}


@app.get("/health")
def health_check(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        return {"status": "healthy", "database": "connected"}
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "status": "unhealthy",
                "database": "disconnected",
            },
        )
