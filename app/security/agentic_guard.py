import base64
import hashlib
import hmac
import json
import time
from typing import Any, Dict, Iterable, Optional, Set, Tuple
from fastapi import Request

from app.config import settings
from app.security.sliding_window_store import InMemorySlidingWindowStore, SlidingWindowStore


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def sign_obligation_token(
    agent_id: str,
    delegated_user: Optional[str],
    obligations: Iterable[str],
    secret: str,
    ttl_seconds: int = 300,
    now: Optional[float] = None,
) -> str:
    """Create an HMAC-SHA256 signed attestation token: base64url(payload_json).base64url(hmac_sig)."""
    issued_at = int(now if now is not None else time.time())
    payload = {
        "agent_id": agent_id,
        "delegated_user": delegated_user or "",
        "obligations": sorted({str(o).strip().lower() for o in obligations if str(o).strip()}),
        "iat": issued_at,
        "exp": issued_at + int(ttl_seconds),
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_obligation_token(
    token: str,
    agent_id: str,
    secret: str,
    now: Optional[float] = None,
) -> Tuple[bool, Set[str], Optional[str]]:
    """Verify HMAC-SHA256 obligation token signature, expiration, and bound agent_id."""
    if not token or "." not in token:
        return False, set(), "malformed_obligation_token"

    parts = token.strip().split(".")
    if len(parts) != 2:
        return False, set(), "malformed_obligation_token"

    payload_b64, sig_b64 = parts
    expected_sig = _b64url_encode(
        hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        return False, set(), "invalid_obligation_signature"

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        return False, set(), "malformed_obligation_payload"

    if not isinstance(payload, dict):
        return False, set(), "malformed_obligation_payload"

    if payload.get("agent_id") != agent_id:
        return False, set(), "agent_id_mismatch"

    current_ts = int(now if now is not None else time.time())
    if int(payload.get("exp", 0)) < current_ts:
        return False, set(), "expired_obligation_token"

    raw_obligations = payload.get("obligations", [])
    if not isinstance(raw_obligations, list):
        return False, set(), "malformed_obligation_list"

    verified = {str(o).strip().lower() for o in raw_obligations if str(o).strip()}
    return True, verified, None


class AgenticGuard:
    """ARGUS-pattern effect-boundary guard for AI agent / MCP requests (OWASP API5:2023)."""

    SENSITIVE_PREFIXES = ("/admin", "/exports", "/mcp")
    DEFAULT_REQUIRED_OBLIGATIONS: Set[str] = {"authz_verified", "dlp_scanned", "human_approved"}

    def __init__(self, store: Optional[SlidingWindowStore] = None):
        self.store: SlidingWindowStore = store or InMemorySlidingWindowStore()

    @staticmethod
    def _parse_obligations(raw_header: str) -> Set[str]:
        if not raw_header:
            return set()
        stripped = raw_header.strip()
        if stripped.startswith("["):
            try:
                items = json.loads(stripped)
                if isinstance(items, list):
                    return {str(x).strip().lower() for x in items if str(x).strip()}
            except Exception:
                pass
        return {item.strip().lower() for item in stripped.split(",") if item.strip()}

    def record_server_obligations(
        self,
        agent_id: str,
        session_id: str,
        obligations: Iterable[str],
        ttl_seconds: Optional[int] = None,
    ) -> None:
        """Record server-attested obligations in the shared SlidingWindowStore ledger."""
        ttl = ttl_seconds if ttl_seconds is not None else settings.AGENTIC_OBLIGATION_TTL_SECONDS
        clean = sorted({str(o).strip().lower() for o in obligations if str(o).strip()})
        key = f"agent_obligations:{agent_id}:{session_id}"
        self.store.set_value(key, json.dumps(clean), ttl_seconds=ttl)

    def _get_server_obligations(self, agent_id: str, session_id: Optional[str]) -> Optional[Set[str]]:
        if not session_id:
            return None
        raw = self.store.get_value(f"agent_obligations:{agent_id}:{session_id}")
        if raw is None:
            return None
        try:
            items = json.loads(raw)
            if isinstance(items, list):
                return {str(o).strip().lower() for o in items if str(o).strip()}
        except Exception:
            pass
        return None

    def evaluate(self, request: Request) -> Dict[str, Any]:
        agent_id = request.headers.get("x-agent-id")
        if not agent_id:
            return {
                "is_agent_request": False,
                "detected": False,
                "attack_type": None,
                "confidence": 0.0,
                "evidence": [],
                "missing_obligations": [],
            }

        path = request.url.path
        delegated = request.headers.get("x-delegated-user") or "unspecified"
        is_sensitive = any(path == prefix or path.startswith(f"{prefix}/") for prefix in self.SENSITIVE_PREFIXES)
        if not is_sensitive:
            return {
                "is_agent_request": True,
                "agent_id": agent_id,
                "delegated_user": delegated,
                "detected": False,
                "attack_type": None,
                "confidence": 0.0,
                "evidence": [],
                "missing_obligations": [],
            }

        attestation_token = request.headers.get("x-obligation-token")
        session_id = request.headers.get("x-agent-session") or request.headers.get("x-session-id")

        provided: Set[str] = set()
        attestation_error: Optional[str] = None

        if attestation_token:
            valid, verified_set, err_reason = verify_obligation_token(
                token=attestation_token,
                agent_id=agent_id,
                secret=settings.AGENTIC_ATTESTATION_SECRET,
            )
            if valid:
                provided = verified_set
            else:
                attestation_error = err_reason
        else:
            ledger_obligations = self._get_server_obligations(agent_id, session_id)
            if ledger_obligations is not None:
                provided = ledger_obligations
            elif not settings.AGENTIC_REQUIRE_SIGNED_OBLIGATIONS:
                provided = self._parse_obligations(request.headers.get("x-obligations", ""))
            else:
                attestation_error = "unsigned_or_invalid_obligation_attestation"

        missing = sorted(self.DEFAULT_REQUIRED_OBLIGATIONS - provided)

        if attestation_error or missing:
            reasons = []
            if attestation_error:
                reasons.append(
                    f"OWASP API5:2023 unsigned_or_invalid_obligation_attestation ({attestation_error}) for agent '{agent_id}' on '{path}'"
                )
            if missing:
                reasons.append(
                    f"OWASP API5:2023 Agent '{agent_id}' (delegated='{delegated}') missing required obligations on '{path}': {', '.join(missing)}"
                )
            return {
                "is_agent_request": True,
                "agent_id": agent_id,
                "delegated_user": delegated,
                "detected": True,
                "attack_type": "AGENT_OBLIGATION_BYPASS",
                "confidence": 0.96,
                "missing_obligations": missing,
                "attestation_error": attestation_error,
                "evidence": reasons,
            }

        return {
            "is_agent_request": True,
            "agent_id": agent_id,
            "delegated_user": delegated,
            "detected": False,
            "attack_type": None,
            "confidence": 0.0,
            "missing_obligations": [],
            "evidence": [],
        }
