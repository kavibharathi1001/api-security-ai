import base64
import json
import re
import urllib.parse
from typing import Any, Dict, Optional
from fastapi import Request

from app.config import settings
from app.security.ip_utils import resolve_client_ip

_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def normalize_payload(raw_text: str, max_passes: int = 3) -> str:
    """Iteratively URL-decode (up to max_passes) and decode \\uXXXX escapes to catch obfuscated payloads."""
    current = raw_text or ""
    for _ in range(max_passes):
        decoded = urllib.parse.unquote_plus(current)
        if decoded == current:
            break
        current = decoded

    if "\\u" in current:
        current = _UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), current)
        current = urllib.parse.unquote_plus(current)

    return current


def extract_principal_id(request: Request) -> Optional[str]:
    """Extract authenticated principal identifier from X-Principal-Id, X-API-Key, or JWT sub."""
    explicit_principal = request.headers.get("x-principal-id")
    if explicit_principal:
        return explicit_principal.strip()

    api_key = request.headers.get("x-api-key")
    if api_key:
        return f"key:{api_key.strip()}"

    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        parts = token.split(".")
        if len(parts) == 3:
            try:
                padded = parts[1] + "=" * (-len(parts[1]) % 4)
                claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8", errors="ignore"))
                if isinstance(claims, dict) and claims.get("sub"):
                    return f"sub:{claims['sub']}"
            except Exception:
                pass
    return None


class FeatureExtractor:
    def __init__(self):
        # Common SQL keywords & control patterns
        self.sql_patterns = [
            r"(\bunion\s+(all\s+)?select\b)",
            r"('|\"|\b)\s*(or|and)\s+('?1'?\s*=\s*'1'|'?a'?\s*=\s*'a'|1=1)",
            r"(\b(drop|truncate|alter)\s+(table|database)\b)",
            r"(--\s*$|/\*.*?\*/|admin'\s*--|'\s*or\s*'1'='1')",
            r"(\bexec(ute)?\s*\()|(\bselect\b.+\bfrom\b)",
        ]

        # XSS indicators
        self.xss_patterns = [
            r"(<script[^>]*>.*?</script>|<script|</script>)",
            r"(javascript\s*:|vbscript\s*:|data\s*:text/html)",
            r"(onload\s*=|onerror\s*=|onclick\s*=|onmouseover\s*=|onfocus\s*=)",
            r"(<iframe|<object|<embed|<applet|<svg[^>]*onload)",
            r"(eval\(|document\.cookie|document\.location|window\.location)",
        ]

        # Path Traversal indicators
        self.traversal_patterns = [
            r"(\.\./|\.\.\\)",
            r"(%2e%2e%2f|%2e%2e/|%2e%2e%5c)",
            r"(/etc/passwd|/etc/shadow|/etc/hosts|c:\\windows\\system32|cmd\.exe)",
        ]

        # Command Injection indicators
        self.cmd_patterns = [
            r"(;\s*cat\b|;\s*ls\b|;\s*whoami\b|;\s*id\b|;\s*pwd\b|;\s*netcat\b|;\s*nc\b|;\s*curl\b|;\s*wget\b|;\s*bash\b|;\s*sh\b|;\s*cmd\b|;\s*powershell\b)",
            r"(&\s*dir\b|&\s*ipconfig\b|&\s*whoami\b|&&\s*id\b|&&\s*whoami\b|\|\s*whoami\b|\|\s*id\b|\$\(whoami\)|\$\(id\)|`id`|`whoami`)",
            r"(\bcat\s+/etc/passwd|;\s*cat\s+/etc/passwd|;\s*id\b|;\s*whoami|&dir\b|&ipconfig\b)",
        ]

    async def extract(
        self,
        request: Request,
        request_body_bytes: bytes,
        request_rate: float,
        burst_rate: float,
        failed_auth_count: int,
        distinct_object_ids: int = 0,
        error_ratio: float = 0.0,
    ) -> Dict[str, Any]:
        client_ip = resolve_client_ip(request, settings.TRUSTED_PROXIES)
        principal_id = extract_principal_id(request)

        endpoint = request.url.path
        method = request.method
        user_agent = request.headers.get("user-agent", "")
        api_key = request.headers.get("x-api-key")

        query_params = dict(request.query_params)
        query_string = request.url.query

        try:
            body_str = request_body_bytes.decode("utf-8", errors="ignore")
        except Exception:
            body_str = ""

        # Multi-pass normalization of query + path + body text for signature inspection
        combined_payload = normalize_payload(f"{endpoint} {query_string} {body_str}")

        payload_size = len(request_body_bytes) + len(query_string.encode("utf-8"))

        has_sql_indicator = any(re.search(pat, combined_payload, re.IGNORECASE) for pat in self.sql_patterns)
        has_xss_indicator = any(re.search(pat, combined_payload, re.IGNORECASE) for pat in self.xss_patterns)
        has_traversal_indicator = any(re.search(pat, combined_payload, re.IGNORECASE) for pat in self.traversal_patterns)
        has_cmd_indicator = any(re.search(pat, combined_payload, re.IGNORECASE) for pat in self.cmd_patterns)

        return {
            "ip": client_ip,
            "principal_id": principal_id,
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
            "distinct_object_ids": distinct_object_ids,
            "error_ratio": error_ratio,
            "has_sql_indicator": has_sql_indicator,
            "has_xss_indicator": has_xss_indicator,
            "has_traversal_indicator": has_traversal_indicator,
            "has_cmd_indicator": has_cmd_indicator,
            "headers": dict(request.headers),
        }
