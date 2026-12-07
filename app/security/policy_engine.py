from typing import Any, Dict
from app.config import settings


class PolicyEngine:
    def __init__(self):
        self.risk_medium = settings.RISK_THRESHOLD_MEDIUM
        self.risk_high = settings.RISK_THRESHOLD_HIGH
        self.risk_critical = settings.RISK_THRESHOLD_CRITICAL

    def evaluate(self, correlation_res: Dict[str, Any]) -> Dict[str, Any]:
        risk_score = correlation_res["risk_score"]
        severity = correlation_res["severity"]
        attack_type = correlation_res["attack_type"]

        if attack_type == "RATE_ABUSE":
            action = "RATE_LIMIT"
            policy_reason = f"Request frequency rate limit exceeded (Risk Score: {risk_score}/100)."
        elif attack_type == "AGENT_OBLIGATION_BYPASS":
            action = "BLOCK"
            policy_reason = f"Agentic effect-boundary obligation check failed (Risk Score: {risk_score}/100)."
        elif risk_score >= self.risk_high or severity in ["HIGH", "CRITICAL"]:
            action = "BLOCK"
            policy_reason = f"High/Critical risk score ({risk_score}/100) triggered automated BLOCK policy."
        elif risk_score >= self.risk_medium or severity == "MEDIUM":
            action = "MONITOR"
            policy_reason = f"Elevated risk score ({risk_score}/100) triggered SECURITY MONITOR policy."
        else:
            action = "ALLOW"
            policy_reason = f"Low risk score ({risk_score}/100) permitted by SECURITY ALLOW policy."

        return {
            "action": action,
            "policy_reason": policy_reason,
            "risk_score": risk_score,
            "severity": severity,
            "attack_type": attack_type,
        }
