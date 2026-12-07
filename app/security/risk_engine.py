from typing import Any, Dict, List, Optional


class RiskEngine:
    def __init__(self):
        pass

    def calculate_risk(
        self,
        signature_res: Dict[str, Any],
        behavior_res: Dict[str, Any],
        anomaly_res: Dict[str, Any],
        spec_res: Optional[Dict[str, Any]] = None,
        agentic_res: Optional[Dict[str, Any]] = None,
        pii_res: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        risk_score = 0
        reasons: List[str] = []
        detection_sources: List[str] = []
        confidence_scores: List[float] = []
        primary_attack_type = "NORMAL"

        # 1. Agentic / MCP Effect-Boundary Violation (Weight: Critical)
        if agentic_res and agentic_res.get("detected"):
            ag_attack = agentic_res["attack_type"]
            ag_conf = float(agentic_res.get("confidence", 0.96))
            ag_weight = int(ag_conf * 90)
            risk_score += ag_weight
            primary_attack_type = ag_attack
            detection_sources.append("Agentic Boundary Guard")
            confidence_scores.append(ag_conf)
            reasons.extend(agentic_res.get("evidence", []))

        # 2. Signature Evidence Evaluation (Weight: High)
        if signature_res.get("detected"):
            sig_attack = signature_res["attack_type"]
            sig_conf = float(signature_res.get("confidence", 0.8))
            sig_weight = int(sig_conf * 85)

            risk_score += sig_weight
            if primary_attack_type == "NORMAL":
                primary_attack_type = sig_attack
            detection_sources.append("Signature Engine")
            confidence_scores.append(sig_conf)
            reasons.extend(signature_res.get("evidence", []))

        # 3. Behavioral Evidence Evaluation (Weight: Medium to High)
        if behavior_res.get("detected"):
            beh_attack = behavior_res["attack_type"]
            beh_conf = float(behavior_res.get("confidence", 0.75))
            beh_weight = int(beh_conf * 70)

            risk_score += beh_weight
            detection_sources.append("Behavioral Engine")
            confidence_scores.append(beh_conf)
            reasons.extend(behavior_res.get("evidence", []))

            if primary_attack_type == "NORMAL":
                primary_attack_type = beh_attack

        # 4. OpenAPI Spec Reconciliation (Shadow / Zombie API - OWASP API9:2023)
        if spec_res and spec_res.get("detected"):
            spec_attack = spec_res["attack_type"]
            spec_conf = float(spec_res.get("confidence", 0.80))
            spec_weight = 42 if spec_attack == "SHADOW_API" else 36

            risk_score += spec_weight
            detection_sources.append("OpenAPI Spec Reconciler")
            confidence_scores.append(spec_conf)
            reasons.extend(spec_res.get("evidence", []))

            if primary_attack_type == "NORMAL":
                primary_attack_type = spec_attack

        # 5. Data-in-Motion PII / Secrets Exposure (OWASP API3:2023)
        if pii_res and pii_res.get("detected"):
            pii_conf = float(pii_res.get("confidence", 0.90))
            pii_weight = int(pii_conf * 70)

            risk_score += pii_weight
            detection_sources.append("PII & Secrets Scanner")
            confidence_scores.append(pii_conf)
            reasons.extend(pii_res.get("evidence", []))

            if primary_attack_type == "NORMAL":
                primary_attack_type = pii_res.get("attack_type", "PII_EXPOSURE")

        # 6. Anomaly Detector Evaluation (Weight: >= 30 so ML-only anomaly triggers MONITOR)
        if anomaly_res.get("is_anomaly"):
            ml_score = float(anomaly_res.get("model_score", 0.5))
            ml_weight = max(30, int(ml_score * 40))

            risk_score += ml_weight
            detection_sources.append("ML Anomaly Detector")
            confidence_scores.append(ml_score)
            reasons.extend(anomaly_res.get("evidence", []))

            if primary_attack_type == "NORMAL":
                primary_attack_type = "UNKNOWN_ANOMALY"

        final_risk_score = min(100, risk_score)

        overall_confidence = (
            sum(confidence_scores) / len(confidence_scores)
            if confidence_scores
            else 0.0
        )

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
            "detection_sources": sorted(set(detection_sources)),
        }
