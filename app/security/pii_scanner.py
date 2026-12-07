import json
import re
from typing import Any, Dict, List, Set, Tuple

MAX_SCAN_BYTES = 64 * 1024  # 64 KB response scan cap
REDACTED_MASK = "***REDACTED***"

_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_SENSITIVE_FIELD_NAMES = {
    "password",
    "passwd",
    "secret",
    "client_secret",
    "private_key",
    "api_secret",
    "access_token",
}


def _passes_luhn(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class PIIScanner:
    """Data-in-motion PII & secrets drift scanner + optional inline DLP redactor (OWASP API3:2023)."""

    def _scan_string_and_redact(self, text: str, tags: Set[str], redact: bool) -> Tuple[str, bool]:
        modified = False
        result = text

        if _SSN_RE.search(result):
            tags.add("SSN")
            if redact:
                result = _SSN_RE.sub(REDACTED_MASK, result)
                modified = True

        # Check Luhn-valid payment cards
        card_matches = list(_CARD_RE.finditer(result))
        if card_matches:
            valid_spans = []
            for m in card_matches:
                digits = re.sub(r"[ -]", "", m.group(0))
                if _passes_luhn(digits):
                    valid_spans.append((m.start(), m.end()))
            if valid_spans:
                tags.add("PAYMENT_CARD")
                if redact:
                    for start, end in reversed(valid_spans):
                        result = result[:start] + REDACTED_MASK + result[end:]
                    modified = True

        if _JWT_RE.search(result):
            tags.add("JWT_TOKEN")
            if redact:
                result = _JWT_RE.sub(REDACTED_MASK, result)
                modified = True

        if _API_KEY_RE.search(result):
            tags.add("API_KEY")
            if redact:
                result = _API_KEY_RE.sub(REDACTED_MASK, result)
                modified = True

        if _EMAIL_RE.search(result):
            tags.add("EMAIL")
            if redact:
                result = _EMAIL_RE.sub(REDACTED_MASK, result)
                modified = True

        return result, modified

    def _walk_json(self, obj: Any, tags: Set[str], redact: bool) -> Tuple[Any, bool]:
        changed = False
        if isinstance(obj, dict):
            new_dict = {}
            for k, v in obj.items():
                key_lower = str(k).lower()
                if key_lower in _SENSITIVE_FIELD_NAMES and v not in (None, "", []):
                    tags.add(f"CREDENTIAL_FIELD:{key_lower}")
                    if isinstance(v, (dict, list)):
                        walked_v, _ = self._walk_json(v, tags, redact)
                        new_dict[k] = walked_v if redact else v
                        if redact:
                            changed = True
                    else:
                        if isinstance(v, str):
                            self._scan_string_and_redact(v, tags, redact=False)
                        if redact:
                            new_dict[k] = REDACTED_MASK
                            changed = True
                        else:
                            new_dict[k] = v
                else:
                    walked_v, sub_changed = self._walk_json(v, tags, redact)
                    new_dict[k] = walked_v
                    if sub_changed:
                        changed = True
            return (new_dict if (redact and changed) else obj), changed

        if isinstance(obj, list):
            new_list = []
            for item in obj:
                walked_item, sub_changed = self._walk_json(item, tags, redact)
                new_list.append(walked_item)
                if sub_changed:
                    changed = True
            return (new_list if (redact and changed) else obj), changed

        if isinstance(obj, str):
            return self._scan_string_and_redact(obj, tags, redact)

        return obj, False

    def scan_and_redact_json(self, payload_bytes: bytes, redact: bool = False) -> Tuple[List[str], bytes]:
        """Scan up to 64KB of JSON payload; optionally mask detected secrets with '***REDACTED***'."""
        if not payload_bytes:
            return [], payload_bytes

        tags: Set[str] = set()
        within_cap = len(payload_bytes) <= MAX_SCAN_BYTES
        sample_str = payload_bytes[:MAX_SCAN_BYTES].decode("utf-8", errors="ignore")

        if within_cap:
            try:
                parsed = json.loads(sample_str)
                redacted_obj, changed = self._walk_json(parsed, tags, redact=redact)
                sorted_tags = sorted(tags)
                if redact and changed:
                    return sorted_tags, json.dumps(redacted_obj).encode("utf-8")
                return sorted_tags, payload_bytes
            except Exception:
                pass

        # Fallback regex-only scan (never truncates or mutates non-JSON / >64KB payloads)
        self._scan_string_and_redact(sample_str, tags, redact=False)
        return sorted(tags), payload_bytes

    def scan_response_bytes(self, body_bytes: bytes, content_type: str = "", redact: bool = False) -> Dict[str, Any]:
        """Scan JSON response bytes for PII/secrets drift without storing raw secret values."""
        if not body_bytes:
            return {"detected": False, "pii_tags": [], "evidence": [], "redacted": False, "body_bytes": body_bytes}

        if content_type and "json" not in content_type.lower():
            return {"detected": False, "pii_tags": [], "evidence": [], "redacted": False, "body_bytes": body_bytes}

        sorted_tags, out_bytes = self.scan_and_redact_json(body_bytes, redact=redact)
        was_redacted = bool(redact and out_bytes != body_bytes)

        if not sorted_tags:
            return {"detected": False, "pii_tags": [], "evidence": [], "redacted": False, "body_bytes": body_bytes}

        return {
            "detected": True,
            "attack_type": "PII_EXPOSURE",
            "confidence": 0.90,
            "pii_tags": sorted_tags,
            "redacted": was_redacted,
            "body_bytes": out_bytes,
            "evidence": [
                f"OWASP API3:2023 Sensitive data exposure detected in response payload (tags: {', '.join(sorted_tags)}, redacted: {str(was_redacted).lower()})"
            ],
        }
