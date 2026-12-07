from typing import Dict, Any, List

class RiskEngine:
    def __init__(self):
        pass

    def calculate_risk(
        self,
        signature_res: Dict[str, Any],
        behavior_res: Dict[str, Any],
        anomaly_res: Dict[str, Any]
    ) -> Dict[str, Any]:
        
        risk_score = 0
        reasons = []
        detection_sources = []
        confidence_scores = []
        primary_attack_type = "NORMAL"

        # 1. Signature Evidence Evaluation (Weight: High)
        if signature_res.get("detected"):
            sig_attack = signature_res["attack_type"]
            sig_conf = signature_res.get("confidence", 0.8)
            sig_weight = int(sig_conf * 85)
            
            risk_score += sig_weight
            primary_attack_type = sig_attack
            detection_sources.append("Signature Engine")
            confidence_scores.append(sig_conf)
            reasons.extend(signature_res.get("evidence", []))

        # 2. Behavioral Evidence Evaluation (Weight: Medium to High)
        if behavior_res.get("detected"):
            beh_attack = behavior_res["attack_type"]
            beh_conf = behavior_res.get("confidence", 0.75)
            beh_weight = int(beh_conf * 70)
            
            risk_score += beh_weight
            detection_sources.append("Behavioral Engine")
            confidence_scores.append(beh_conf)
            reasons.extend(behavior_res.get("evidence", []))

            # Prioritize specific signature attack type if present, otherwise set to behavioral attack type
            if primary_attack_type == "NORMAL":
                primary_attack_type = beh_attack

        # 3. Anomaly Detector Evaluation (Weight: Moderate)
        if anomaly_res.get("is_anomaly"):
            ml_score = anomaly_res.get("model_score", 0.5)
            ml_weight = int(ml_score * 25)
            
            risk_score += max(15, ml_weight)
            detection_sources.append("ML Anomaly Detector")
            confidence_scores.append(ml_score)
            reasons.extend(anomaly_res.get("evidence", []))

            if primary_attack_type == "NORMAL":
                primary_attack_type = "UNKNOWN_ANOMALY"

        # Cap risk score at 100
        final_risk_score = min(100, risk_score)

        # Average confidence score across active detection sources
        overall_confidence = (
            sum(confidence_scores) / len(confidence_scores) 
            if confidence_scores else 0.0
        )

        # Determine Severity Level
        if final_risk_score >= 80:
            severity = "CRITICAL"
        elif final_risk_score >= 60:
            severity = "HIGH"
        elif final_risk_score >= 30:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        if not reasons:
            reasons.append("Normal request profile; no security threat signatures or anomalies detected.")

        return {
            "risk_score": final_risk_score,
            "severity": severity,
            "attack_type": primary_attack_type,
            "confidence": round(overall_confidence, 2),
            "reasons": reasons,
            "detection_sources": list(set(detection_sources))
        }
