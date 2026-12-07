from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.api.auth_deps import verify_soc_auth
from app.database import get_db
from app.repositories.security_event_repository import SecurityEventRepository
from app.services.report_service import ReportService

router = APIRouter(tags=["Security Events"])


@router.get("/events", dependencies=[Depends(verify_soc_auth)])
def get_events(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    repo = SecurityEventRepository(db)
    events = repo.get_recent_events(limit=limit, offset=offset)
    return [e.to_dict() for e in events]


@router.get("/events/{event_id}", dependencies=[Depends(verify_soc_auth)])
def get_event_by_id(event_id: int, db: Session = Depends(get_db)):
    repo = SecurityEventRepository(db)
    evt = repo.get_event_by_id(event_id)
    if not evt:
        raise HTTPException(status_code=404, detail="Security event not found")
    return evt.to_dict()


@router.get("/reports/sarif", dependencies=[Depends(verify_soc_auth)])
def download_sarif_report(
    limit: int = Query(500, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    svc = ReportService(db)
    return svc.generate_sarif_report(limit=limit)
