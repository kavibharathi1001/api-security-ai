import re
import urllib.parse
from typing import Dict, Any
from fastapi import Request

class FeatureExtractor:
    def __init__(self):
        # Common SQL keywords & control patterns
        self.sql_patterns = [
            r"(\bunion\s+(all\s+)?select\b)",
            r"('|\"|\b)\s*(or|and)\s+('?1'?\s*=\s*'1'|'?a'?\s*=\s*'a'|1=1)",
            r"(\b(drop|truncate|alter)\s+(table|database)\b)",
            r"(--\s*$|/\*.*?\*/|admin'\s*--|'\s*or\s*'1'='1')",
            r"(\bexec(ute)?\s*\()|(\bselect\b.+\bfrom\b)"
        ]
        
        # XSS indicators
        self.xss_patterns = [
            r"(<script[^>]*>.*?</script>|<script|</script>)",
            r"(javascript\s*:|vbscript\s*:|data\s*:text/html)",
            r"(onload\s*=|onerror\s*=|onclick\s*=|onmouseover\s*=|onfocus\s*=)",
            r"(<iframe|<object|<embed|<applet|<svg[^>]*onload)",
            r"(eval\(|document\.cookie|document\.location|window\.location)"
        ]
        
        # Path Traversal indicators
        self.traversal_patterns = [
            r"(\.\./|\.\.\\)",
            r"(%2e%2e%2f|%2e%2e/|%2e%2e%5c)",
            r"(/etc/passwd|/etc/shadow|/etc/hosts|c:\\windows\\system32|cmd\.exe)"
        ]
        
        # Command Injection indicators
        self.cmd_patterns = [
            r"(;\s*cat\b|;\s*ls\b|;\s*whoami\b|;\s*id\b|;\s*pwd\b|;\s*netcat\b|;\s*nc\b|;\s*curl\b|;\s*wget\b|;\s*bash\b|;\s*sh\b|;\s*cmd\b|;\s*powershell\b)",
            r"(&\s*dir\b|&\s*ipconfig\b|&\s*whoami\b|&&\s*id\b|&&\s*whoami\b|\|\s*whoami\b|\|\s*id\b|\$\(whoami\)|\$\(id\)|`id`|`whoami`)",
            r"(\bcat\s+/etc/passwd|;\s*cat\s+/etc/passwd|;\s*id\b|;\s*whoami|&dir\b|&ipconfig\b)"
        ]

    async def extract(
        self, 
        request: Request, 
        request_body_bytes: bytes,
        request_rate: float,
        burst_rate: float,
        failed_auth_count: int
    ) -> Dict[str, Any]:
        
        client_ip = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "127.0.0.1")
        if "," in client_ip:
            client_ip = client_ip.split(",")[0].strip()
            
        endpoint = request.url.path
        method = request.method
        user_agent = request.headers.get("user-agent", "")
        api_key = request.headers.get("x-api-key")
        
        query_params = dict(request.query_params)
        query_string = request.url.query
        
        body_str = ""
        try:
            body_str = request_body_bytes.decode("utf-8", errors="ignore")
        except Exception:
            body_str = ""

        # Decode full query + body text for pattern inspection
        combined_payload = urllib.parse.unquote_plus(f"{query_string} {body_str}")
        
        payload_size = len(request_body_bytes) + len(query_string.encode("utf-8"))
        
        # Check security indicators
        has_sql_indicator = any(re.search(pat, combined_payload, re.IGNORECASE) for pat in self.sql_patterns)
        has_xss_indicator = any(re.search(pat, combined_payload, re.IGNORECASE) for pat in self.xss_patterns)
        has_traversal_indicator = any(re.search(pat, combined_payload, re.IGNORECASE) for pat in self.traversal_patterns)
        has_cmd_indicator = any(re.search(pat, combined_payload, re.IGNORECASE) for pat in self.cmd_patterns)

        return {
            "ip": client_ip,
            "endpoint": endpoint,
            "method": method,
            "user_agent": user_agent,
            "api_key": api_key,
            "query_params": query_params,
            "combined_payload": combined_payload,
            "payload_size": payload_size,
            "request_rate": request_rate,
            "burst_rate": burst_rate,
            "failed_auth_count": failed_auth_count,
            "has_sql_indicator": has_sql_indicator,
            "has_xss_indicator": has_xss_indicator,
            "has_traversal_indicator": has_traversal_indicator,
            "has_cmd_indicator": has_cmd_indicator,
            "headers": dict(request.headers)
        }
