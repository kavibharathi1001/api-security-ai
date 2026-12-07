import uuid
from typing import Dict, Any
from fastapi import Request
from sqlalchemy.orm import Session

from app.security.feature_extractor import FeatureExtractor
from app.security.signature_detector import SignatureDetector
from app.security.behavior_detector import BehaviorDetector
from app.security.anomaly_detector import AnomalyDetector
from app.security.correlation_engine import CorrelationEngine
from app.security.policy_engine import PolicyEngine
from app.repositories.security_event_repository import SecurityEventRepository

class DetectionService:
    def __init__(self):
        self.feature_extractor = FeatureExtractor()
        self.signature_detector = SignatureDetector()
        self.behavior_detector = BehaviorDetector()
        self.anomaly_detector = AnomalyDetector()
        self.correlation_engine = CorrelationEngine()
        self.policy_engine = PolicyEngine()

    async def inspect_and_log_request(
        self,
        request: Request,
        request_body_bytes: bytes,
        request_id: str,
        db: Session
    ) -> Dict[str, Any]:
        
        repo = SecurityEventRepository(db)
        client_ip = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "127.0.0.1")
        if "," in client_ip:
            client_ip = client_ip.split(",")[0].strip()

        is_failed_login = False # set if post to login fails later

        # Record request timestamp in sliding window
        self.behavior_detector.record_request(ip=client_ip, is_failed_login=False)

        # 1. Feature Extraction
        req_rates = self.behavior_detector.ip_timestamps.get(client_ip, [])
        req_rate = float(len(req_rates))
        burst_rate = float(len([t for t in req_rates if t > (req_rates[-1] - 10)])) if req_rates else 0.0
        failed_auth_count = len(self.behavior_detector.ip_failed_logins.get(client_ip, []))

        extracted_features = await self.feature_extractor.extract(
            request=request,
            request_body_bytes=request_body_bytes,
            request_rate=req_rate,
            burst_rate=burst_rate,
            failed_auth_count=failed_auth_count
        )

        # 2. Parallel Detection Engines
        signature_res = self.signature_detector.detect(extracted_features)
        behavior_res = self.behavior_detector.detect(extracted_features)
        anomaly_res = self.anomaly_detector.detect(extracted_features)

        # 3. Correlation Engine
        correlation_res = self.correlation_engine.correlate(
            extracted_features=extracted_features,
            signature_res=signature_res,
            behavior_res=behavior_res,
            anomaly_res=anomaly_res
        )

        # 4. Policy Engine Decision
        policy_res = self.policy_engine.evaluate(correlation_res)

        # 5. Persist Security Event to DB
        event_record = {
            "request_id": request_id,
            "ip_address": extracted_features["ip"],
            "endpoint": extracted_features["endpoint"],
            "method": extracted_features["method"],
            "user_agent": extracted_features["user_agent"],
            "api_key_id": extracted_features["api_key"],
            "attack_type": correlation_res["attack_type"],
            "confidence": correlation_res["confidence"],
            "risk_score": correlation_res["risk_score"],
            "severity": correlation_res["severity"],
            "action": policy_res["action"],
            "status_code": 403 if policy_res["action"] == "BLOCK" else (429 if policy_res["action"] == "RATE_LIMIT" else 200),
            "detection_source": correlation_res["detection_sources"],
            "evidence": correlation_res["reasons"]
        }

        saved_event = repo.create_event(event_record)

        return {
            "request_id": request_id,
            "threat_detected": correlation_res["threat_detected"],
            "attack_type": correlation_res["attack_type"],
            "confidence": f"{int(correlation_res['confidence'] * 100)}%",
            "risk_score": correlation_res["risk_score"],
            "severity": correlation_res["severity"],
            "action": policy_res["action"],
            "reasons": correlation_res["reasons"],
            "detection_sources": correlation_res["detection_sources"],
            "policy_reason": policy_res["policy_reason"],
            "event_id": saved_event.id
        }

    def record_failed_login(self, ip: str):
        self.behavior_detector.record_request(ip=ip, is_failed_login=True)

# Shared Singleton DetectionService Instance
detection_service = DetectionService()

