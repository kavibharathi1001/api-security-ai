from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session
from app.database import get_db
from app.services.statistics_service import StatisticsService
from app.services.report_service import ReportService

router = APIRouter(tags=["Statistics & Telemetry"])

@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    svc = StatisticsService(db)
    return svc.get_dashboard_stats()

@router.get("/metrics")
def get_metrics(db: Session = Depends(get_db)):
    svc = StatisticsService(db)
    stats = svc.get_dashboard_stats()
    time_series = svc.get_recent_time_series(limit=20)
    return {
        "summary": stats,
        "recent_time_series": time_series
    }

@router.get("/attacks/summary")
def get_attacks_summary(db: Session = Depends(get_db)):
    svc = StatisticsService(db)
    stats = svc.get_dashboard_stats()
    return {
        "total_threats": stats["threats_detected"],
        "attack_breakdown": stats["attack_types"],
        "blocked_count": stats["blocked_requests"],
        "monitored_count": stats["monitored_requests"]
    }

@router.get("/reports/txt")
def download_txt_report(db: Session = Depends(get_db)):
    svc = ReportService(db)
    report_text = svc.generate_txt_report()
    return Response(content=report_text, media_type="text/plain")

@router.get("/reports/csv")
def download_csv_report(db: Session = Depends(get_db)):
    svc = ReportService(db)
    csv_text = svc.generate_csv_report()
    return Response(content=csv_text, media_type="text/csv")
