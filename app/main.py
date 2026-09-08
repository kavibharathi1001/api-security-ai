import uuid
import time
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from app.database import init_db, SessionLocal
from app.config import settings
from app.services.detection_service import detection_service
from app.services.seed_service import seed_database_if_needed

from app.api.routes_health import router as health_router
from app.api.routes_stats import router as stats_router
from app.api.routes_events import router as events_router
from app.api.routes_security import router as security_router

# Initialize database tables & seed initial telemetry
init_db()
seed_database_if_needed()

# Instantiate FastAPI application
app = FastAPI(
    title=settings.APP_NAME,
    version="2.0.0",
    description="Production Enterprise AI API Security Detection and Response Platform"
)

# Enable CORS for security dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# 🔐 ENTERPRISE SECURITY & TRACEABILITY MIDDLEWARE
@app.middleware("http")
async def security_inspection_middleware(request: Request, call_next):
    # Skip non-inspected / internal endpoints
    exempt_paths = ["/", "/health", "/stats", "/events", "/metrics", "/attacks/summary", "/docs", "/openapi.json", "/reports/txt", "/reports/csv"]
    if request.url.path in exempt_paths or request.url.path.startswith("/events/"):
        response = await call_next(request)
        return response

    # 1. Unique Request ID Traceability (X-Request-ID)
    request_id = request.headers.get("x-request-id") or f"REQ-{uuid.uuid4().hex[:8].upper()}"

    # Read request body
    body_bytes = await request.body()
    
    # 2. Database Session Context
    db = SessionLocal()
    try:
        # 3. Comprehensive Inspection & Persistence
        sec_result = await detection_service.inspect_and_log_request(
            request=request,
            request_body_bytes=body_bytes,
            request_id=request_id,
            db=db
        )
    finally:
        db.close()

    # 4. Policy Action Enforcement
    if sec_result["action"] == "BLOCK":
        return JSONResponse(
            status_code=403,
            headers={"X-Request-ID": request_id},
            content={
                "error": "Blocked by AI Security Platform Policy",
                "request_id": request_id,
                "threat_detected": sec_result["threat_detected"],
                "attack_type": sec_result["attack_type"],
                "action": sec_result["action"],
                "confidence": sec_result["confidence"],
                "risk_score": sec_result["risk_score"],
                "severity": sec_result["severity"],
                "reasons": sec_result["reasons"],
                "detection_sources": sec_result["detection_sources"],
                "policy_reason": sec_result["policy_reason"]
            }
        )
    elif sec_result["action"] == "RATE_LIMIT":
        return JSONResponse(
            status_code=429,
            headers={"X-Request-ID": request_id, "Retry-After": "60"},
            content={
                "error": "Rate Limit Exceeded - Request Throttled",
                "request_id": request_id,
                "threat_detected": sec_result["threat_detected"],
                "attack_type": sec_result["attack_type"],
                "action": sec_result["action"],
                "confidence": sec_result["confidence"],
                "risk_score": sec_result["risk_score"],
                "severity": sec_result["severity"],
                "reasons": sec_result["reasons"],
                "detection_sources": sec_result["detection_sources"],
                "policy_reason": sec_result["policy_reason"]
            }
        )

    # 5. Proceed for ALLOW or MONITOR requests
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


# Register Routers
app.include_router(health_router)
app.include_router(stats_router)
app.include_router(events_router)
app.include_router(security_router)

@app.get("/")
def root():
    return {
        "status": "online",
        "service": settings.APP_NAME,
        "version": "2.0.0",
        "docs_url": "/docs"
    }