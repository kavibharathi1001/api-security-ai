from typing import Dict, Any
from app.security.risk_engine import RiskEngine

class CorrelationEngine:
    def __init__(self):
        self.risk_engine = RiskEngine()

    def correlate(
        self,
        extracted_features: Dict[str, Any],
        signature_res: Dict[str, Any],
        behavior_res: Dict[str, Any],
        anomaly_res: Dict[str, Any]
    ) -> Dict[str, Any]:
        
        # Calculate risk and severity using multi-vector evidence
        risk_analysis = self.risk_engine.calculate_risk(
            signature_res=signature_res,
            behavior_res=behavior_res,
            anomaly_res=anomaly_res
        )

        return {
            "threat_detected": (risk_analysis["attack_type"] != "NORMAL" or risk_analysis["risk_score"] >= 30),
            "attack_type": risk_analysis["attack_type"],
            "confidence": risk_analysis["confidence"],
            "risk_score": risk_analysis["risk_score"],
            "severity": risk_analysis["severity"],
            "reasons": risk_analysis["reasons"],
            "detection_sources": risk_analysis["detection_sources"],
            "signature_details": signature_res,
            "behavior_details": behavior_res,
            "anomaly_details": anomaly_res
        }
