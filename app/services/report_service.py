from datetime import datetime, timezone
from typing import Any, Dict, List
import pandas as pd
from sqlalchemy.orm import Session
from app.config import settings
from app.repositories.security_event_repository import SecurityEventRepository

SARIF_RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "SQL_INJECTION": {
        "id": "OWASP-API8-SQLI",
        "name": "SQLInjectionAttempt",
        "short": "SQL Injection payload detected",
        "standard": "OWASP API8:2023 / NIST SP 800-228",
    },
    "XSS": {
        "id": "OWASP-API8-XSS",
        "name": "CrossSiteScriptingAttempt",
        "short": "Cross-Site Scripting (XSS) payload detected",
        "standard": "OWASP API8:2023 / NIST SP 800-228",
    },
    "PATH_TRAVERSAL": {
        "id": "OWASP-API8-TRAVERSAL",
        "name": "PathTraversalAttempt",
        "short": "Directory / path traversal payload detected",
        "standard": "OWASP API8:2023 / NIST SP 800-228",
    },
    "COMMAND_INJECTION": {
        "id": "OWASP-API8-CMDI",
        "name": "CommandInjectionAttempt",
        "short": "OS command injection payload detected",
        "standard": "OWASP API8:2023 / NIST SP 800-228",
    },
    "BRUTE_FORCE": {
        "id": "OWASP-API2-BRUTEFORCE",
        "name": "AuthenticationBruteForce",
        "short": "Repeated failed authentication attempts",
        "standard": "OWASP API2:2023 / NIST SP 800-228",
    },
    "RATE_ABUSE": {
        "id": "OWASP-API4-RATEABUSE",
        "name": "UnrestrictedResourceConsumption",
        "short": "Burst / sustained rate limit abuse detected",
        "standard": "OWASP API4:2023 / NIST SP 800-228",
    },
    "BOT": {
        "id": "OWASP-API6-AUTOMATION",
        "name": "AutomatedScannerDetected",
        "short": "Automated security scanner footprint detected",
        "standard": "OWASP API6:2023 / NIST SP 800-228",
    },
    "OBJECT_ENUMERATION": {
        "id": "OWASP-API1-BOLA",
        "name": "BrokenObjectLevelAuthorizationEnumeration",
        "short": "High-cardinality object ID enumeration detected",
        "standard": "OWASP API1:2023 / NIST SP 800-228",
    },
    "PII_EXPOSURE": {
        "id": "OWASP-API3-BOPLA",
        "name": "SensitiveDataOrPIIExposure",
        "short": "Unexpected PII or credential drift in JSON response",
        "standard": "OWASP API3:2023 / NIST SP 800-228",
    },
    "AGENT_OBLIGATION_BYPASS": {
        "id": "OWASP-API5-AGENT-BFLA",
        "name": "AgenticObligationBoundaryViolation",
        "short": "Agent/MCP request missing required security obligations",
        "standard": "OWASP API5:2023 / NIST SP 800-228",
    },
    "SHADOW_API": {
        "id": "OWASP-API9-SHADOW",
        "name": "ShadowAPIEndpointAccess",
        "short": "Traffic observed on undeclared API route",
        "standard": "OWASP API9:2023 / NIST SP 800-228",
    },
    "ZOMBIE_API": {
        "id": "OWASP-API9-ZOMBIE",
        "name": "ZombieAPIEndpointAccess",
        "short": "Traffic observed on deprecated API route",
        "standard": "OWASP API9:2023 / NIST SP 800-228",
    },
    "UNKNOWN_ANOMALY": {
        "id": "NIST-800-228-ML-ANOMALY",
        "name": "BehavioralMLAnomaly",
        "short": "Statistical traffic anomaly detected by IsolationForest",
        "standard": "NIST SP 800-228",
    },
}


class ReportService:
    def __init__(self, db: Session):
        self.repo = SecurityEventRepository(db)

    def generate_txt_report(self) -> str:
        stats = self.repo.get_statistics()
        recent_events = self.repo.get_recent_events(limit=10)

        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        report = f"""
===================================================================
                  AI API SECURITY PLATFORM REPORT
===================================================================
Generated At : {now_str}

1. EXECUTIVE SUMMARY
-------------------------------------------------------------------
Total Requests Processed : {stats['total_requests']}
Threats Detected         : {stats['threats_detected']}
Blocked Requests         : {stats['blocked_requests']}
Monitored Requests       : {stats['monitored_requests']}
Unique Clients (IPs)     : {stats['unique_clients']}

2. ATTACK TYPE DISTRIBUTION
-------------------------------------------------------------------
Bot Traffic              : {stats['attack_types'].get('BOT', 0)}
Brute Force              : {stats['attack_types'].get('BRUTE_FORCE', 0)}
Rate Abuse / DDoS        : {stats['attack_types'].get('RATE_ABUSE', 0)}
SQL Injection            : {stats['attack_types'].get('SQL_INJECTION', 0)}
XSS                      : {stats['attack_types'].get('XSS', 0)}
Path Traversal           : {stats['attack_types'].get('PATH_TRAVERSAL', 0)}
Command Injection        : {stats['attack_types'].get('COMMAND_INJECTION', 0)}
Object Enumeration (BOLA): {stats['attack_types'].get('OBJECT_ENUMERATION', 0)}
Shadow API (API9)        : {stats['attack_types'].get('SHADOW_API', 0)}
Zombie API (API9)        : {stats['attack_types'].get('ZOMBIE_API', 0)}
PII / Secrets Drift      : {stats['attack_types'].get('PII_EXPOSURE', 0)}
Agent Obligation Bypass  : {stats['attack_types'].get('AGENT_OBLIGATION_BYPASS', 0)}
Unknown Anomaly          : {stats['attack_types'].get('UNKNOWN_ANOMALY', 0)}

3. RECENT SECURITY EVENTS
-------------------------------------------------------------------
"""
        for evt in recent_events:
            ts = evt.timestamp.strftime("%H:%M:%S") if evt.timestamp else "N/A"
            report += f"[{ts}] REQ: {evt.request_id} | IP: {evt.ip_address} | Endpoint: {evt.endpoint} | Type: {evt.attack_type} | Risk: {evt.risk_score} | Action: {evt.action}\n"

        report += "\n===================================================================\n"
        return report

    def generate_csv_report(self) -> str:
        recent_events = self.repo.get_recent_events(limit=500)
        data = [e.to_dict() for e in recent_events]
        if not data:
            return "id,timestamp,request_id,ip_address,endpoint,attack_type,risk_score,severity,action\n"
        df = pd.DataFrame(data)
        return df.to_csv(index=False)

    def generate_sarif_report(self, limit: int = 500) -> Dict[str, Any]:
        """Generate a SARIF 2.1.0 JSON report mapped to OWASP API Top 10 2023 & NIST SP 800-228."""
        events = self.repo.get_recent_events(limit=limit)
        threat_events = [e for e in events if e.attack_type != "NORMAL"]

        rules_by_id: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        severity_to_level = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }

        for evt in threat_events:
            rule_meta = SARIF_RULE_CATALOG.get(
                evt.attack_type,
                {
                    "id": f"APISEC-{evt.attack_type}",
                    "name": evt.attack_type,
                    "short": f"Security threat detected: {evt.attack_type}",
                    "standard": "OWASP API Security Top 10 2023",
                },
            )
            rule_id = rule_meta["id"]
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": rule_meta["name"],
                    "shortDescription": {"text": rule_meta["short"]},
                    "properties": {
                        "standard": rule_meta["standard"],
                        "attack_type": evt.attack_type,
                    },
                }

            reasons_text = "; ".join(evt.evidence or []) or rule_meta["short"]
            results.append(
                {
                    "ruleId": rule_id,
                    "level": severity_to_level.get(str(evt.severity).upper(), "warning"),
                    "message": {
                        "text": f"[{evt.request_id}] {evt.method} {evt.endpoint} from {evt.ip_address} -> {evt.action} (Risk {evt.risk_score}/100): {reasons_text}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": (evt.endpoint or "/").lstrip("/") or "root",
                                }
                            }
                        }
                    ],
                    "properties": {
                        "request_id": evt.request_id,
                        "ip_address": evt.ip_address,
                        "action": evt.action,
                        "risk_score": evt.risk_score,
                        "severity": evt.severity,
                        "confidence": evt.confidence,
                        "detection_sources": evt.detection_source or [],
                        "timestamp": evt.timestamp.isoformat() if evt.timestamp else None,
                    },
                }
            )

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": settings.APP_NAME,
                            "version": settings.APP_VERSION,
                            "informationUri": "https://owasp.org/API-Security/",
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
