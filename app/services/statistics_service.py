from sqlalchemy.orm import Session
from app.repositories.security_event_repository import SecurityEventRepository

class StatisticsService:
    def __init__(self, db: Session):
        self.repo = SecurityEventRepository(db)

    def get_dashboard_stats(self):
        stats = self.repo.get_statistics()
        return stats

    def get_recent_time_series(self, limit: int = 20):
        events = self.repo.get_recent_time_series(limit=limit)
        time_series_data = []
        for e in events:
            time_series_data.append({
                "timestamp": e.timestamp.strftime("%H:%M:%S") if e.timestamp else "",
                "risk_score": e.risk_score,
                "action": e.action,
                "attack_type": e.attack_type
            })
        return time_series_data
