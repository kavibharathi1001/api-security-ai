from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, Index
from datetime import datetime, timezone
from app.database import Base

def _utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=_utc_now, index=True)
    request_id = Column(String(64), index=True, nullable=False)
    ip_address = Column(String(45), index=True, nullable=False)
    endpoint = Column(String(255), index=True, nullable=False)
    method = Column(String(10), nullable=False)
    user_agent = Column(String(512), nullable=True)
    api_key_id = Column(String(100), nullable=True)
    
    attack_type = Column(String(50), index=True, nullable=False, default="NORMAL")
    confidence = Column(Float, nullable=False, default=0.0)
    risk_score = Column(Integer, index=True, nullable=False, default=0)
    severity = Column(String(20), index=True, nullable=False, default="LOW")
    action = Column(String(20), index=True, nullable=False, default="ALLOW")
    
    status_code = Column(Integer, nullable=True)
    detection_source = Column(JSON, nullable=True) # list of detection engines
    evidence = Column(JSON, nullable=True)         # detailed reasons & rules matched
    created_at = Column(DateTime, default=_utc_now)

    __table_args__ = (
        Index("idx_events_ip_timestamp", "ip_address", "timestamp"),
        Index("idx_events_attack_severity", "attack_type", "severity"),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "request_id": self.request_id,
            "ip_address": self.ip_address,
            "endpoint": self.endpoint,
            "method": self.method,
            "user_agent": self.user_agent,
            "api_key_id": self.api_key_id,
            "attack_type": self.attack_type,
            "confidence": round(self.confidence, 2),
            "risk_score": self.risk_score,
            "severity": self.severity,
            "action": self.action,
            "status_code": self.status_code,
            "detection_source": self.detection_source or [],
            "evidence": self.evidence or [],
            "created_at": self.created_at.isoformat() if self.created_at else None
        }
