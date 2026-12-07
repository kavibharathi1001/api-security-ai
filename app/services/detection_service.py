from typing import Any, Dict, List, Optional
from fastapi import Request
from sqlalchemy.orm import Session

from app.config import settings
from app.repositories.security_event_repository import SecurityEventRepository
from app.security.agentic_guard import AgenticGuard
from app.security.anomaly_detector import AnomalyDetector
from app.security.behavior_detector import BehaviorDetector
from app.security.correlation_engine import CorrelationEngine
from app.security.feature_extractor import FeatureExtractor, extract_principal_id
from app.security.ip_utils import resolve_client_ip
from app.security.pii_scanner import PIIScanner
from app.security.policy_engine import PolicyEngine
from app.security.signature_detector import SignatureDetector
from app.security.spec_reconciler import SpecReconciler
from app.services.alert_service import alert_service
from app.services.audit_logger import audit_logger


class DetectionService:
    def __init__(self):
        self.feature_extractor = FeatureExtractor()
        self.signature_detector = SignatureDetector()
        self.behavior_detector = BehaviorDetector()
        self.anomaly_detector = AnomalyDetector()
        self.spec_reconciler = SpecReconciler()
        self.pii_scanner = PIIScanner()
        # Share the Redis/memory SlidingWindowStore with AgenticGuard for server-side obligation ledger
        self.agentic_guard = AgenticGuard(store=self.behavior_detector.store)
        self.correlation_engine = CorrelationEngine()
        self.policy_engine = PolicyEngine()

    async def evaluate_incoming_request(
        self,
        request: Request,
        request_body_bytes: bytes,
        request_id: str,
    ) -> Dict[str, Any]:
        """Run pre-handler security pipeline without blocking on DB persistence."""
        client_ip = resolve_client_ip(request, settings.TRUSTED_PROXIES)
        principal_id = extract_principal_id(request)

        # 1. OpenAPI Spec Reconciliation & Dynamic Object-ID Extraction
        spec_res = self.spec_reconciler.reconcile(request.method, request.url.path)
        route_template = spec_res["route_template"]
        path_params = spec_res.get("path_params", {})

        # 2. Record Request & Object Access in Sliding Windows
        self.behavior_detector.record_request(ip=client_ip, is_failed_login=False, principal_id=principal_id)

        distinct_object_ids = 0
        if path_params:
            obj_id_val = ":".join(str(v) for v in path_params.values())
            distinct_object_ids = self.behavior_detector.record_object_access(
                ip=client_ip,
                route_template=route_template,
                object_id=obj_id_val,
                principal_id=principal_id,
            )

        rate_metrics = self.behavior_detector.get_rate_metrics(client_ip, principal_id=principal_id)
        req_rate = float(rate_metrics["req_per_minute"])
        burst_rate = float(rate_metrics["req_per_10sec"])
        failed_auth_count = int(rate_metrics["failed_logins_count"])

        # Compute actor error ratio across recent window
        err_count = 0
        for actor_key in self.behavior_detector._actor_keys(client_ip, principal_id):
            err_count = max(err_count, self.behavior_detector.store.count(f"err:{actor_key}", window_seconds=60))
        error_ratio = round(min(1.0, err_count / max(1.0, req_rate)), 3)

        # 3. Feature Extraction
        extracted_features = await self.feature_extractor.extract(
            request=request,
            request_body_bytes=request_body_bytes,
            request_rate=req_rate,
            burst_rate=burst_rate,
            failed_auth_count=failed_auth_count,
            distinct_object_ids=distinct_object_ids,
            error_ratio=error_ratio,
        )

        # 4. Parallel Security Engines
        signature_res = self.signature_detector.detect(extracted_features)
        behavior_res = self.behavior_detector.detect(extracted_features)
        anomaly_res = self.anomaly_detector.detect(extracted_features)
        agentic_res = self.agentic_guard.evaluate(request)

        # 5. Correlation & Policy Evaluation
        correlation_res = self.correlation_engine.correlate(
            extracted_features=extracted_features,
            signature_res=signature_res,
            behavior_res=behavior_res,
            anomaly_res=anomaly_res,
            spec_res=spec_res,
            agentic_res=agentic_res,
        )
        policy_res = self.policy_engine.evaluate(correlation_res)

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
            "evidence": correlation_res["reasons"],
        }

        return {
            "request_id": request_id,
            "route_template": route_template,
            "principal_id": principal_id,
            "extracted_features": extracted_features,
            "signature_res": signature_res,
            "behavior_res": behavior_res,
            "anomaly_res": anomaly_res,
            "spec_res": spec_res,
            "agentic_res": agentic_res,
            "correlation_res": correlation_res,
            "policy_res": policy_res,
            "event_record": event_record,
            "threat_detected": correlation_res["threat_detected"],
            "attack_type": correlation_res["attack_type"],
            "confidence": f"{int(correlation_res['confidence'] * 100)}%",
            "risk_score": correlation_res["risk_score"],
            "severity": correlation_res["severity"],
            "action": policy_res["action"],
            "reasons": correlation_res["reasons"],
            "detection_sources": correlation_res["detection_sources"],
            "policy_reason": policy_res["policy_reason"],
        }

    def inspect_outgoing_response(
        self,
        evaluation: Dict[str, Any],
        response_bytes: bytes,
        content_type: str,
        status_code: int,
    ) -> Dict[str, Any]:
        """Scan JSON responses for PII/Secrets drift, optionally redact inline, and update audit & inventory."""
        event_record = evaluation["event_record"]
        event_record["status_code"] = status_code

        if status_code >= 400:
            self.record_error(event_record["ip_address"], principal_id=evaluation.get("principal_id"))

        pii_res = self.pii_scanner.scan_response_bytes(
            response_bytes,
            content_type=content_type,
            redact=settings.PII_REDACT_MODE,
        )
        pii_tags: List[str] = pii_res.get("pii_tags", [])
        evaluation["pii_redacted"] = bool(pii_res.get("redacted", False))
        evaluation["response_bytes"] = pii_res.get("body_bytes", response_bytes)

        if pii_res.get("detected"):
            correlation_res = self.correlation_engine.correlate(
                extracted_features=evaluation["extracted_features"],
                signature_res=evaluation["signature_res"],
                behavior_res=evaluation["behavior_res"],
                anomaly_res=evaluation["anomaly_res"],
                spec_res=evaluation["spec_res"],
                agentic_res=evaluation["agentic_res"],
                pii_res=pii_res,
            )
            policy_res = self.policy_engine.evaluate(correlation_res)
            event_record["attack_type"] = correlation_res["attack_type"]
            event_record["confidence"] = correlation_res["confidence"]
            event_record["risk_score"] = correlation_res["risk_score"]
            event_record["severity"] = correlation_res["severity"]
            event_record["action"] = policy_res["action"]
            event_record["detection_source"] = correlation_res["detection_sources"]
            event_record["evidence"] = correlation_res["reasons"]
            evaluation["correlation_res"] = correlation_res
            evaluation["policy_res"] = policy_res

        self.spec_reconciler.update_inventory_outcome(
            endpoint=evaluation["route_template"],
            method=event_record["method"],
            risk_score=int(event_record["risk_score"]),
            pii_tags=pii_tags,
        )
        return evaluation

    def persist_and_alert(self, event_record: Dict[str, Any], db: Optional[Session] = None) -> Optional[int]:
        """Persist event (sync when SYNC_AUDIT_LOGGING=True, else via bounded background queue) and dispatch alerts."""
        alert_service.dispatch_if_needed(event_record)

        if settings.SYNC_AUDIT_LOGGING:
            if db is not None:
                repo = SecurityEventRepository(db)
                saved = repo.create_event(event_record)
                audit_logger.record_sync_write()
                return saved.id
            return audit_logger._persist_sync(event_record)

        audit_logger.enqueue(event_record)
        return None

    async def inspect_and_log_request(
        self,
        request: Request,
        request_body_bytes: bytes,
        request_id: str,
        db: Session,
    ) -> Dict[str, Any]:
        """Full inspection + persistence wrapper used by /analyze endpoint."""
        evaluation = await self.evaluate_incoming_request(
            request=request,
            request_body_bytes=request_body_bytes,
            request_id=request_id,
        )
        event_id = self.persist_and_alert(evaluation["event_record"], db=db)
        self.spec_reconciler.update_inventory_outcome(
            endpoint=evaluation["route_template"],
            method=evaluation["event_record"]["method"],
            risk_score=int(evaluation["risk_score"]),
        )
        return {
            "request_id": request_id,
            "threat_detected": evaluation["threat_detected"],
            "attack_type": evaluation["attack_type"],
            "confidence": evaluation["confidence"],
            "risk_score": evaluation["risk_score"],
            "severity": evaluation["severity"],
            "action": evaluation["action"],
            "reasons": evaluation["reasons"],
            "detection_sources": evaluation["detection_sources"],
            "policy_reason": evaluation["policy_reason"],
            "event_id": event_id,
        }

    def record_failed_login(self, ip: str, principal_id: Optional[str] = None) -> None:
        self.behavior_detector.record_request(ip=ip, is_failed_login=True, principal_id=principal_id)

    def record_error(self, ip: str, principal_id: Optional[str] = None) -> None:
        for actor in self.behavior_detector._actor_keys(ip, principal_id):
            self.behavior_detector.store.record(f"err:{actor}", window_seconds=60)


detection_service = DetectionService()
