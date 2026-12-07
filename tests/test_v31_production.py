import json
import time
import joblib
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app, detection_service
from app.security.agentic_guard import sign_obligation_token
from app.services.audit_logger import AsyncAuditLogger
from train_model import train_and_save

client = TestClient(app)


def test_forged_unsigned_x_obligations_is_blocked():
    """Forged raw X-Obligations header must be rejected (403) under AGENTIC_REQUIRE_SIGNED_OBLIGATIONS=True."""
    assert settings.AGENTIC_REQUIRE_SIGNED_OBLIGATIONS is True
    res = client.post(
        "/mcp/tools/execute",
        headers={
            "User-Agent": "LangGraph/1.0",
            "X-Agent-Id": "agent-spoof",
            "X-Delegated-User": "alice",
            "X-Obligations": "authz_verified,dlp_scanned,human_approved",
        },
    )
    assert res.status_code == 403
    body = res.json()
    assert body["attack_type"] == "AGENT_OBLIGATION_BYPASS"
    assert any("unsigned_or_invalid_obligation_attestation" in r for r in body["reasons"])


def test_tampered_expired_and_valid_signed_obligation_token():
    """Tampered, expired, or mismatched-agent tokens are blocked (403); valid matching token returns 200."""
    valid_token = sign_obligation_token(
        agent_id="agent-trusted",
        delegated_user="bob",
        obligations=["authz_verified", "dlp_scanned", "human_approved"],
        secret=settings.AGENTIC_ATTESTATION_SECRET,
        ttl_seconds=300,
    )

    # 1. Tampered signature -> 403
    payload_part, sig_part = valid_token.split(".")
    flipped = ("A" if sig_part[0] != "A" else "B") + sig_part[1:]
    tampered_res = client.post(
        "/mcp/tools/execute",
        headers={"X-Agent-Id": "agent-trusted", "X-Obligation-Token": f"{payload_part}.{flipped}"},
    )
    assert tampered_res.status_code == 403
    assert tampered_res.json()["attack_type"] == "AGENT_OBLIGATION_BYPASS"

    # 2. Expired token -> 403
    expired_token = sign_obligation_token(
        agent_id="agent-trusted",
        delegated_user="bob",
        obligations=["authz_verified", "dlp_scanned", "human_approved"],
        secret=settings.AGENTIC_ATTESTATION_SECRET,
        ttl_seconds=1,
        now=time.time() - 120,
    )
    expired_res = client.post(
        "/mcp/tools/execute",
        headers={"X-Agent-Id": "agent-trusted", "X-Obligation-Token": expired_token},
    )
    assert expired_res.status_code == 403
    assert expired_res.json()["attack_type"] == "AGENT_OBLIGATION_BYPASS"

    # 3. Mismatched X-Agent-Id -> 403
    mismatch_res = client.post(
        "/mcp/tools/execute",
        headers={"X-Agent-Id": "other-agent", "X-Obligation-Token": valid_token},
    )
    assert mismatch_res.status_code == 403

    # 4. Valid matching token -> 200
    ok_res = client.post(
        "/mcp/tools/execute",
        headers={"X-Agent-Id": "agent-trusted", "X-Delegated-User": "bob", "X-Obligation-Token": valid_token},
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["status"] == "executed"


def test_agentic_attest_endpoint_and_server_ledger(monkeypatch):
    """POST /api/agentic/attest issues a signed token and optionally records server-side ledger obligations."""
    monkeypatch.setattr(settings, "SOC_API_KEY", "soc-attest-secret")
    # Unauthorized without SOC_API_KEY
    unauth = client.post("/api/agentic/attest", json={"agent_id": "agent-ledger", "obligations": ["authz_verified"]})
    assert unauth.status_code == 401

    attest_res = client.post(
        "/api/agentic/attest",
        headers={"X-SOC-API-Key": "soc-attest-secret"},
        json={
            "agent_id": "agent-ledger",
            "delegated_user": "charlie",
            "obligations": ["authz_verified", "dlp_scanned", "human_approved"],
            "session_id": "sess-999",
        },
    )
    assert attest_res.status_code == 200
    token = attest_res.json()["token"]

    # Works via signed token
    res_tok = client.post("/mcp/tools/execute", headers={"X-Agent-Id": "agent-ledger", "X-Obligation-Token": token})
    assert res_tok.status_code == 200

    # Also works via server-side ledger session lookup
    res_sess = client.post("/mcp/tools/execute", headers={"X-Agent-Id": "agent-ledger", "X-Agent-Session": "sess-999"})
    assert res_sess.status_code == 200


def test_inline_pii_redaction_mode(monkeypatch):
    """PII_REDACT_MODE=True masks SSN, Luhn-valid payment cards, API keys, and password fields inline."""
    route_path = "/test-pii-leak-v31"
    if not any(getattr(r, "path", None) == route_path for r in app.routes):
        @app.get(route_path)
        def _leaky_endpoint():
            return JSONResponse(
                {
                    "safe_name": "Alice",
                    "ssn": "123-45-6789",
                    "card": "4532-0151-1283-0366",
                    "api_key": "sk-testsecretkey1234567890",
                    "password": "MySecretPassword!",
                    "role": "analyst",
                }
            )

    monkeypatch.setattr(settings, "PII_REDACT_MODE", True)
    res = client.get(route_path, headers={"User-Agent": "Mozilla/5.0"})
    assert res.status_code == 200
    assert res.headers.get("x-pii-redacted") == "true"

    data = res.json()
    assert data["safe_name"] == "Alice"
    assert data["role"] == "analyst"
    assert data["ssn"] == "***REDACTED***"
    assert data["card"] == "***REDACTED***"
    assert data["api_key"] == "***REDACTED***"
    assert data["password"] == "***REDACTED***"


def test_audit_queue_telemetry_and_overflow_drop_counter():
    """GET /health and GET /metrics expose audit_queue telemetry, and queue overflow increments dropped."""
    health = client.get("/health").json()
    assert health["version"] == "3.1.0"
    assert "audit_queue" in health
    for k in ("depth", "maxsize", "enqueued", "written", "dropped", "mode"):
        assert k in health["audit_queue"]

    metrics = client.get("/metrics").json()
    assert "audit_queue" in metrics

    # Forced overflow test on a small AsyncAuditLogger(maxsize=1)
    small_logger = AsyncAuditLogger(maxsize=1)
    # Pause worker thread by patching _persist_sync briefly or saturating queue before worker drains
    import threading
    gate = threading.Event()
    orig_persist = small_logger._persist_sync

    def blocking_persist(rec):
        gate.wait(timeout=1.5)
        return None

    small_logger._persist_sync = blocking_persist
    try:
        # First enqueue is picked up by worker (blocks on gate), second fills queue (maxsize=1), third overflows
        small_logger.enqueue({"dummy": 1})
        time.sleep(0.05)
        small_logger.enqueue({"dummy": 2})
        ok3 = small_logger.enqueue({"dummy": 3})
        assert ok3 is False
        telem = small_logger.get_telemetry()
        assert telem["dropped"] >= 1
        assert telem["maxsize"] == 1
    finally:
        gate.set()
        small_logger.flush(timeout=1.5)
        small_logger._persist_sync = orig_persist


def test_train_model_from_db_produces_loadable_pipeline(tmp_path):
    """train_model --from-db --output <tmp> trains and atomically saves a 6-feature Pipeline."""
    # Ensure at least one ALLOW/NORMAL event exists in DB
    client.get("/data", headers={"User-Agent": "Mozilla/5.0"})

    out_model = tmp_path / "model_from_db.pkl"
    summary = train_and_save(
        from_db=True,
        min_samples=50,
        output_path=str(out_model),
        db_url=settings.DATABASE_URL,
    )
    assert out_model.exists()
    assert summary["real_samples"] >= 1
    assert summary["total_samples"] >= 50

    loaded = joblib.load(out_model)
    assert isinstance(loaded, dict)
    assert loaded["features"] == [
        "req_per_sec",
        "burst_rate",
        "payload_size",
        "failed_logins",
        "distinct_object_ids",
        "error_ratio",
    ]
    assert hasattr(loaded["model"], "predict")
