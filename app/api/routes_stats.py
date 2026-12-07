from typing import List, Optional
from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth_deps import verify_soc_auth
from app.config import settings
from app.database import get_db
from app.security.agentic_guard import sign_obligation_token
from app.services.audit_logger import audit_logger
from app.services.detection_service import detection_service
from app.services.report_service import ReportService
from app.services.statistics_service import StatisticsService

router = APIRouter(tags=["Statistics & Telemetry"])


class AgenticAttestRequest(BaseModel):
    agent_id: str = Field(..., min_length=1)
    delegated_user: Optional[str] = ""
    obligations: List[str] = Field(default_factory=list)
    session_id: Optional[str] = None
    ttl_seconds: Optional[int] = None


@router.get("/stats", dependencies=[Depends(verify_soc_auth)])
def get_stats(db: Session = Depends(get_db)):
    svc = StatisticsService(db)
    return svc.get_dashboard_stats()


@router.get("/metrics", dependencies=[Depends(verify_soc_auth)])
def get_metrics(db: Session = Depends(get_db)):
    svc = StatisticsService(db)
    stats = svc.get_dashboard_stats()
    time_series = svc.get_recent_time_series(limit=20)
    return {
        "summary": stats,
        "recent_time_series": time_series,
        "audit_queue": audit_logger.get_telemetry(),
    }


@router.get("/attacks/summary", dependencies=[Depends(verify_soc_auth)])
def get_attacks_summary(db: Session = Depends(get_db)):
    svc = StatisticsService(db)
    stats = svc.get_dashboard_stats()
    return {
        "total_threats": stats["threats_detected"],
        "attack_breakdown": stats["attack_types"],
        "blocked_count": stats["blocked_requests"],
        "monitored_count": stats["monitored_requests"],
    }


@router.get("/api/inventory", dependencies=[Depends(verify_soc_auth)])
def get_api_inventory():
    return {
        "endpoints": detection_service.spec_reconciler.get_inventory(),
    }


@router.post("/api/agentic/attest", dependencies=[Depends(verify_soc_auth)])
def issue_agentic_attestation(payload: AgenticAttestRequest):
    ttl = payload.ttl_seconds if payload.ttl_seconds is not None else settings.AGENTIC_OBLIGATION_TTL_SECONDS
    token = sign_obligation_token(
        agent_id=payload.agent_id,
        delegated_user=payload.delegated_user,
        obligations=payload.obligations,
        secret=settings.AGENTIC_ATTESTATION_SECRET,
        ttl_seconds=ttl,
    )
    if payload.session_id:
        detection_service.agentic_guard.record_server_obligations(
            agent_id=payload.agent_id,
            session_id=payload.session_id,
            obligations=payload.obligations,
            ttl_seconds=ttl,
        )
    return {
        "token": token,
        "agent_id": payload.agent_id,
        "delegated_user": payload.delegated_user,
        "obligations": sorted({o.strip().lower() for o in payload.obligations if o.strip()}),
        "expires_in": ttl,
    }


@router.get("/reports/txt", dependencies=[Depends(verify_soc_auth)])
def download_txt_report(db: Session = Depends(get_db)):
    svc = ReportService(db)
    report_text = svc.generate_txt_report()
    return Response(content=report_text, media_type="text/plain")


@router.get("/reports/csv", dependencies=[Depends(verify_soc_auth)])
def download_csv_report(db: Session = Depends(get_db)):
    svc = ReportService(db)
    csv_text = svc.generate_csv_report()
    return Response(content=csv_text, media_type="text/csv")
