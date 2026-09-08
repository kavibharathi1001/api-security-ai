import re
from typing import Dict, Any, List

class SignatureDetector:
    def __init__(self):
        # Precise, evidence-backed patterns with descriptions & confidence scores
        self.rules = {
            "SQL_INJECTION": [
                {
                    "pattern": r"(\bUNION\s+(ALL\s+)?SELECT\b)",
                    "evidence": "SQL UNION SELECT payload detected",
                    "confidence": 0.95
                },
                {
                    "pattern": r"('|\"|\b)\s*(OR|AND)\s+('?1'?\s*=\s*'1'|'?a'?\s*=\s*'a'|1=1)",
                    "evidence": "SQL boolean authentication bypass pattern ('OR 1=1') detected",
                    "confidence": 0.92
                },
                {
                    "pattern": r"(--\s*$|/\*.*?\*/|#\s*$)",
                    "evidence": "SQL comment syntax detected in input",
                    "confidence": 0.85
                },
                {
                    "pattern": r"(\b(DROP|TRUNCATE|ALTER)\s+(TABLE|DATABASE)\b)",
                    "evidence": "SQL DDL structural manipulation syntax detected",
                    "confidence": 0.98
                }
            ],
            "XSS": [
                {
                    "pattern": r"(<script[^>]*>[\s\S]*?</script>|<script[^>]*>)",
                    "evidence": "Executable HTML <script> tag payload detected",
                    "confidence": 0.96
                },
                {
                    "pattern": r"(javascript\s*:|vbscript\s*:)",
                    "evidence": "Inline script URI scheme detected",
                    "confidence": 0.90
                },
                {
                    "pattern": r"(onload|onerror|onclick|onmouseover|onfocus)\s*=\s*['\"]?[^'\">]+",
                    "evidence": "HTML inline event handler payload detected",
                    "confidence": 0.88
                },
                {
                    "pattern": r"(<iframe|<object|<embed|<svg[^>]*onload)",
                    "evidence": "Embedded HTML vector payload detected",
                    "confidence": 0.90
                }
            ],
            "PATH_TRAVERSAL": [
                {
                    "pattern": r"(\.\./\.\./|\.\.\\\.\.\\)",
                    "evidence": "Recursive directory traversal sequence ('../../') detected",
                    "confidence": 0.92
                },
                {
                    "pattern": r"(%2e%2e%2f|%2e%2e/|%2e%2e%5c)",
                    "evidence": "URL-encoded directory traversal sequence detected",
                    "confidence": 0.90
                },
                {
                    "pattern": r"(/etc/passwd|/etc/shadow|c:\\windows\\system32)",
                    "evidence": "Attempt to access sensitive operating system system file detected",
                    "confidence": 0.95
                }
            ],
            "COMMAND_INJECTION": [
                {
                    "pattern": r"(;|\|\||&&|\$\(|`)\s*(whoami|id\b|cat\b|ls\b|pwd\b|dir\b|ipconfig\b|netcat\b|nc\b|curl\b|wget\b|bash\b|sh\b|cmd\b|powershell\b)",
                    "evidence": "System command execution / shell chaining payload detected",
                    "confidence": 0.98
                },
                {
                    "pattern": r"(\bcat\s+/etc/passwd|;\s*ls\b|;\s*dir\b|;\s*ipconfig\b)",
                    "evidence": "Shell command separator or sensitive system binary execution detected",
                    "confidence": 0.98
                }
            ]
        }

    def detect(self, extracted_features: Dict[str, Any]) -> Dict[str, Any]:
        combined_payload = extracted_features.get("combined_payload", "")
        
        detected_signatures = []
        highest_confidence = 0.0
        primary_attack_type = None
        evidence_list = []

        for attack_type, rule_list in self.rules.items():
            for rule in rule_list:
                if re.search(rule["pattern"], combined_payload, re.IGNORECASE):
                    evidence_list.append(rule["evidence"])
                    detected_signatures.append({
                        "attack_type": attack_type,
                        "evidence": rule["evidence"],
                        "confidence": rule["confidence"]
                    })
                    if rule["confidence"] > highest_confidence:
                        highest_confidence = rule["confidence"]
                        primary_attack_type = attack_type

        return {
            "detected": len(detected_signatures) > 0,
            "attack_type": primary_attack_type,
            "confidence": highest_confidence,
            "evidence": evidence_list,
            "all_matches": detected_signatures
        }
