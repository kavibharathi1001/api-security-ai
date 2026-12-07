import uuid
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes_events import router as events_router
from app.api.routes_health import router as health_router
from app.api.routes_security import router as security_router
from app.api.routes_stats import router as stats_router
from app.config import settings
from app.database import init_db
from app.security.pii_scanner import MAX_SCAN_BYTES
from app.services.detection_service import detection_service
from app.services.seed_service import seed_database_if_needed

# Initialize database tables & seed initial telemetry
init_db()
seed_database_if_needed()

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Production Enterprise AI API Security Detection and Response Platform",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_inspection_middleware(request: Request, call_next):
    exempt_paths = {
        "/",
        "/health",
        "/stats",
        "/events",
        "/metrics",
        "/attacks/summary",
        "/api/inventory",
        "/api/agentic/attest",
        "/docs",
        "/openapi.json",
        "/reports/txt",
        "/reports/csv",
        "/reports/sarif",
        "/analyze",
    }
    if request.url.path in exempt_paths or request.url.path.startswith("/events/"):
        return await call_next(request)

    request_id = request.headers.get("x-request-id") or f"REQ-{uuid.uuid4().hex[:8].upper()}"
    body_bytes = await request.body()

    sec_result = await detection_service.evaluate_incoming_request(
        request=request,
        request_body_bytes=body_bytes,
        request_id=request_id,
    )

    if sec_result["action"] == "BLOCK":
        detection_service.spec_reconciler.update_inventory_outcome(
            endpoint=sec_result["route_template"],
            method=sec_result["event_record"]["method"],
            risk_score=int(sec_result["risk_score"]),
        )
        detection_service.persist_and_alert(sec_result["event_record"])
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
                "policy_reason": sec_result["policy_reason"],
            },
        )

    if sec_result["action"] == "RATE_LIMIT":
        detection_service.spec_reconciler.update_inventory_outcome(
            endpoint=sec_result["route_template"],
            method=sec_result["event_record"]["method"],
            risk_score=int(sec_result["risk_score"]),
        )
        detection_service.persist_and_alert(sec_result["event_record"])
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
                "policy_reason": sec_result["policy_reason"],
            },
        )

    # Proceed for ALLOW or MONITOR requests
    response = await call_next(request)

    content_type = response.headers.get("content-type", "")
    if "application/json" in content_type.lower():
        chunks = [chunk async for chunk in response.body_iterator]
        resp_body = b"".join(chunks)
        scan_input = resp_body if settings.PII_REDACT_MODE else resp_body[:MAX_SCAN_BYTES]
        detection_service.inspect_outgoing_response(
            evaluation=sec_result,
            response_bytes=scan_input,
            content_type=content_type,
            status_code=response.status_code,
        )
        detection_service.persist_and_alert(sec_result["event_record"])

        out_body = sec_result.get("response_bytes", resp_body)
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        headers["Content-Length"] = str(len(out_body))
        headers["X-Request-ID"] = request_id
        if sec_result.get("pii_redacted"):
            headers["X-PII-Redacted"] = "true"
        return Response(
            content=out_body,
            status_code=response.status_code,
            headers=headers,
            media_type=response.media_type,
        )

    detection_service.inspect_outgoing_response(
        evaluation=sec_result,
        response_bytes=b"",
        content_type=content_type,
        status_code=response.status_code,
    )
    detection_service.persist_and_alert(sec_result["event_record"])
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
        "version": settings.APP_VERSION,
        "docs_url": "/docs",
    }
