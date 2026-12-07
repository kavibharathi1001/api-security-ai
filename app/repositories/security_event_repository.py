from datetime import datetime, timedelta, timezone
from sqlalchemy import desc, func
from sqlalchemy.orm import Session
from app.models.security_event import SecurityEvent


class SecurityEventRepository:
    def __init__(self, db: Session):
        self.db = db

    def create_event(self, event_data: dict) -> SecurityEvent:
        event = SecurityEvent(**event_data)
        self.db.add(event)
        self.db.commit()
        self.db.refresh(event)
        return event

    def get_recent_events(self, limit: int = 50, offset: int = 0):
        return (
            self.db.query(SecurityEvent)
            .order_by(desc(SecurityEvent.timestamp), desc(SecurityEvent.id))
            .offset(offset)
            .limit(limit)
            .all()
        )

    def get_event_by_id(self, event_id: int):
        return self.db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()

    def get_event_by_request_id(self, request_id: str):
        return self.db.query(SecurityEvent).filter(SecurityEvent.request_id == request_id).first()

    def get_statistics(self, time_window_minutes: int = 60):
        _since_time = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=time_window_minutes)

        total_requests = self.db.query(func.count(SecurityEvent.id)).scalar() or 0

        threats_detected = (
            self.db.query(func.count(SecurityEvent.id))
            .filter(SecurityEvent.attack_type != "NORMAL")
            .scalar() or 0
        )

        blocked_requests = (
            self.db.query(func.count(SecurityEvent.id))
            .filter(SecurityEvent.action == "BLOCK")
            .scalar() or 0
        )

        monitored_requests = (
            self.db.query(func.count(SecurityEvent.id))
            .filter(SecurityEvent.action == "MONITOR")
            .scalar() or 0
        )

        unique_clients = (
            self.db.query(func.count(func.distinct(SecurityEvent.ip_address)))
            .scalar() or 0
        )

        attack_counts = (
            self.db.query(SecurityEvent.attack_type, func.count(SecurityEvent.id))
            .group_by(SecurityEvent.attack_type)
            .all()
        )

        attack_types_dict = {
            "NORMAL": 0,
            "BOT": 0,
            "BRUTE_FORCE": 0,
            "RATE_ABUSE": 0,
            "SQL_INJECTION": 0,
            "XSS": 0,
            "PATH_TRAVERSAL": 0,
            "COMMAND_INJECTION": 0,
            "OBJECT_ENUMERATION": 0,
            "SHADOW_API": 0,
            "ZOMBIE_API": 0,
            "PII_EXPOSURE": 0,
            "AGENT_OBLIGATION_BYPASS": 0,
            "UNKNOWN_ANOMALY": 0,
        }

        for attack_type, count in attack_counts:
            attack_types_dict[attack_type] = count

        return {
            "total_requests": total_requests,
            "threats_detected": threats_detected,
            "blocked_requests": blocked_requests,
            "monitored_requests": monitored_requests,
            "unique_clients": unique_clients,
            "attack_types": attack_types_dict,
        }

    def get_recent_time_series(self, limit: int = 20):
        events = (
            self.db.query(SecurityEvent)
            .order_by(desc(SecurityEvent.timestamp), desc(SecurityEvent.id))
            .limit(limit)
            .all()
        )
        events.reverse()
        return events
