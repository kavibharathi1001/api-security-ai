import random
from datetime import datetime, timedelta
from app.database import SessionLocal, init_db
from app.models.security_event import SecurityEvent

def seed_database_if_needed():
    init_db()
    db = SessionLocal()
    try:
        count = db.query(SecurityEvent).count()
        if count >= 15:
            return

        print("🌱 Seeding initial realistic security telemetry events...")
        
        sample_scenarios = [
            {
                "attack_type": "SQL_INJECTION",
                "ip_address": "192.168.1.105",
                "endpoint": "/api/v1/users",
                "method": "GET",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "risk_score": 92.0,
                "severity": "CRITICAL",
                "action": "BLOCK",
                "threat_detected": True,
                "confidence": 0.95,
                "evidence": ["SQL UNION SELECT payload detected", "SQL boolean authentication bypass pattern ('OR 1=1') detected"],
                "detection_sources": ["Signature Engine", "ML Anomaly Detector"],
                "policy_reason": "Risk score 92.0 exceeds block threshold (60.0)"
            },
            {
                "attack_type": "XSS",
                "ip_address": "45.33.21.90",
                "endpoint": "/api/v1/comments",
                "method": "POST",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
                "risk_score": 88.0,
                "severity": "CRITICAL",
                "action": "BLOCK",
                "threat_detected": True,
                "confidence": 0.92,
                "evidence": ["Executable HTML <script> tag payload detected"],
                "detection_sources": ["Signature Engine"],
                "policy_reason": "Risk score 88.0 exceeds block threshold (60.0)"
            },
            {
                "attack_type": "BOT",
                "ip_address": "185.220.101.5",
                "endpoint": "/data",
                "user_agent": "sqlmap/1.5.2#stable (http://sqlmap.org)",
                "risk_score": 75.0,
                "severity": "HIGH",
                "action": "BLOCK",
                "threat_detected": True,
                "confidence": 0.85,
                "evidence": ["Known malicious security scanner User-Agent string detected"],
                "detection_sources": ["Behavioral Detector"],
                "policy_reason": "Known automated security scanner blocked"
            },
            {
                "attack_type": "BRUTE_FORCE",
                "ip_address": "103.25.40.12",
                "endpoint": "/login",
                "method": "POST",
                "user_agent": "Python-urllib/3.9",
                "risk_score": 70.0,
                "severity": "HIGH",
                "action": "BLOCK",
                "threat_detected": True,
                "confidence": 0.80,
                "evidence": ["Excessive failed authentication attempts (6 failures in 60s)"],
                "detection_sources": ["Behavioral Detector"],
                "policy_reason": "Brute force threshold exceeded"
            },
            {
                "attack_type": "PATH_TRAVERSAL",
                "ip_address": "198.51.100.44",
                "endpoint": "/download",
                "method": "GET",
                "user_agent": "Mozilla/5.0 (X11; Linux x86_64)",
                "risk_score": 85.0,
                "severity": "CRITICAL",
                "action": "BLOCK",
                "threat_detected": True,
                "confidence": 0.90,
                "evidence": ["Recursive directory traversal sequence ('../../') detected", "Attempt to access /etc/passwd"],
                "detection_sources": ["Signature Engine"],
                "policy_reason": "Path traversal attack attempt blocked"
            },
            {
                "attack_type": "RATE_ABUSE",
                "ip_address": "203.0.113.195",
                "endpoint": "/api/v1/products",
                "method": "GET",
                "user_agent": "Go-http-client/1.1",
                "risk_score": 65.0,
                "severity": "HIGH",
                "action": "BLOCK",
                "threat_detected": True,
                "confidence": 0.75,
                "evidence": ["High frequency request burst (22 requests / 10s)"],
                "detection_sources": ["Behavioral Detector"],
                "policy_reason": "Rate abuse threshold exceeded"
            },
            {
                "attack_type": "NORMAL",
                "ip_address": "192.168.1.50",
                "endpoint": "/data",
                "method": "GET",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "risk_score": 5.0,
                "severity": "LOW",
                "action": "ALLOW",
                "threat_detected": False,
                "confidence": 0.99,
                "evidence": [],
                "detection_sources": [],
                "policy_reason": "Normal request pattern"
            }
        ]

        now = datetime.utcnow()
        for i in range(25):
            scenario = random.choice(sample_scenarios)
            ts = now - timedelta(minutes=random.randint(1, 120))
            req_id = f"REQ-SEED{i:03d}"
            
            event = SecurityEvent(
                request_id=req_id,
                timestamp=ts,
                ip_address=scenario["ip_address"],
                endpoint=scenario["endpoint"],
                method=scenario["method"],
                user_agent=scenario["user_agent"],
                payload_size=random.randint(120, 2048),
                attack_type=scenario["attack_type"],
                risk_score=scenario["risk_score"],
                severity=scenario["severity"],
                action=scenario["action"],
                threat_detected=scenario["threat_detected"],
                confidence=scenario["confidence"],
                evidence=scenario["evidence"],
                detection_sources=scenario["detection_sources"],
                policy_reason=scenario["policy_reason"]
            )
            db.add(event)
            
        db.commit()
        print("✅ Database successfully seeded with 25 initial events!")
    except Exception as e:
        print(f"Error seeding database: {e}")
        db.rollback()
    finally:
        db.close()
