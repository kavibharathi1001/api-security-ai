from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.database import get_db
from app.repositories.security_event_repository import SecurityEventRepository

router = APIRouter(tags=["Security Events"])

@router.get("/events")
def get_events(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    repo = SecurityEventRepository(db)
    events = repo.get_recent_events(limit=limit, offset=offset)
    return [e.to_dict() for e in events]

@router.get("/events/{event_id}")
def get_event_by_id(event_id: int, db: Session = Depends(get_db)):
    repo = SecurityEventRepository(db)
    evt = repo.get_event_by_id(event_id)
    if not evt:
        raise HTTPException(status_code=404, detail="Security event not found")
    return evt.to_dict()
