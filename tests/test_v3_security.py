import json
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import settings
from app.database import SessionLocal
from app.main import app, detection_service
from app.models.security_event import SecurityEvent
from app.security.agentic_guard import sign_obligation_token
from app.security.feature_extractor import normalize_payload
from app.security.pii_scanner import PIIScanner

client = TestClient(app)


def test_untrusted_xff_spoofing_cannot_bypass_bruteforce_or_ratelimit(monkeypatch):
    """Untrusted X-Forwarded-For headers must be ignored so rotating spoofed IPs cannot bypass limits."""
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "")

    for i in range(5):
        res = client.post(
            "/login",
            data={"username": "admin", "password": f"bad_{i}"},
            headers={"x-forwarded-for": f"203.0.113.{i + 1}"},
        )
        assert res.status_code == 401

    # 6th attempt with yet another spoofed XFF IP still belongs to peer 'testclient' -> BLOCK (403)
    blocked = client.post(
        "/login",
        data={"username": "admin", "password": "bad_5"},
        headers={"x-forwarded-for": "198.51.100.99"},
    )
    assert blocked.status_code == 403
    assert blocked.json()["attack_type"] == "BRUTE_FORCE"


def test_trusted_proxy_uses_rightmost_untrusted_hop(monkeypatch):
    """When peer is a trusted proxy, take rightmost untrusted hop rather than client-spoofed leftmost IP."""
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "testclient,10.0.0.0/8")
    res = client.post(
        "/analyze",
        json={"ok": True},
        headers={"x-forwarded-for": "1.1.1.1, 198.51.100.77, 10.0.0.5"},
    )
    assert res.status_code == 200
    db = SessionLocal()
    try:
        evt = db.query(SecurityEvent).filter(SecurityEvent.id == res.json()["event_id"]).first()
        assert evt is not None
        assert evt.ip_address == "198.51.100.77"
    finally:
        db.close()


def test_double_encoded_sqli_and_traversal_blocked():
    """Double-encoded payloads (%2527, %252e%252e%252f) and unicode escapes must be normalized and blocked."""
    assert "'" in normalize_payload("id=1%2527%20OR%20%25271%2527=%25271")
    assert "../../" in normalize_payload("%252e%252e%252f%252e%252e%252fetc%252fpasswd")

    sqli_res = client.get(
        "/data?id=1%2527%20OR%20%25271%2527%3D%25271%20--",
        headers={"User-Agent": "Mozilla/5.0"},
    )
    assert sqli_res.status_code == 403
    assert sqli_res.json()["attack_type"] == "SQL_INJECTION"

    trav_res = client.get(
        "/data?file=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
        headers={"User-Agent": "Mozilla/5.0"},
    )
    assert trav_res.status_code == 403
    assert trav_res.json()["attack_type"] == "PATH_TRAVERSAL"


def test_ml_only_anomaly_triggers_monitor():
    """An ML-only anomaly without signature/behavioral hits must yield risk_score >= 30 and MONITOR."""
    corr = detection_service.correlation_engine.correlate(
        extracted_features={},
        signature_res={"detected": False},
        behavior_res={"detected": False},
        anomaly_res={
            "is_anomaly": True,
            "model_score": 0.65,
            "evidence": ["Statistical traffic anomaly detected by ML IsolationForest model"],
        },
    )
    policy = detection_service.policy_engine.evaluate(corr)
    assert corr["attack_type"] == "UNKNOWN_ANOMALY"
    assert corr["risk_score"] >= 30
    assert policy["action"] == "MONITOR"


def test_shadow_and_zombie_api_detection():
    """Undeclared endpoints emit SHADOW_API and deprecated OpenAPI routes emit ZOMBIE_API."""
    shadow_res = client.get("/shadow/undocumented-debug", headers={"User-Agent": "Mozilla/5.0"})
    assert shadow_res.status_code == 404  # Route does not exist, still reconciled & logged
    req_id_shadow = shadow_res.headers.get("x-request-id")

    zombie_res = client.get("/api/v1/legacy", headers={"User-Agent": "Mozilla/5.0"})
    assert zombie_res.status_code == 200
    req_id_zombie = zombie_res.headers.get("x-request-id")

    db = SessionLocal()
    try:
        shadow_evt = db.query(SecurityEvent).filter(SecurityEvent.request_id == req_id_shadow).first()
        zombie_evt = db.query(SecurityEvent).filter(SecurityEvent.request_id == req_id_zombie).first()
        assert shadow_evt is not None and shadow_evt.attack_type == "SHADOW_API"
        assert shadow_evt.action == "MONITOR"
        assert zombie_evt is not None and zombie_evt.attack_type == "ZOMBIE_API"
        assert zombie_evt.action == "MONITOR"
    finally:
        db.close()

    inventory = detection_service.spec_reconciler.get_inventory()
    statuses = {(item["method"], item["endpoint"]): item["status"] for item in inventory}
    assert statuses.get(("GET", "/shadow/undocumented-debug")) == "SHADOW_API"
    assert statuses.get(("GET", "/api/v1/legacy")) == "ZOMBIE_API"


def test_pii_response_drift_scanner_detects_tags_without_storing_secrets():
    """PII scanner flags SSN/EMAIL/credential fields and never stores raw secret values."""
    scanner = PIIScanner()
    secret_ssn = "123-45-6789"
    secret_email = "alice.secret@example.com"
    secret_pw = "SuperSecretPass99!"
    payload = json.dumps({"ssn": secret_ssn, "email": secret_email, "password": secret_pw}).encode("utf-8")

    res = scanner.scan_response_bytes(payload, content_type="application/json")
    assert res["detected"] is True
    assert res["attack_type"] == "PII_EXPOSURE"
    assert "SSN" in res["pii_tags"]
    assert "EMAIL" in res["pii_tags"]
    assert "CREDENTIAL_FIELD:password" in res["pii_tags"]

    evidence_blob = " ".join(res["evidence"])
    assert secret_ssn not in evidence_blob
    assert secret_email not in evidence_blob
    assert secret_pw not in evidence_blob


def test_object_id_enumeration_bola_detection():
    """Accessing > OBJECT_ENUM_THRESHOLD distinct object IDs in 60s triggers OBJECT_ENUMERATION (403)."""
    for uid in range(1, settings.OBJECT_ENUM_THRESHOLD + 1):
        res = client.get(f"/users/{uid}", headers={"User-Agent": "Mozilla/5.0"})
        assert res.status_code == 200

    # Next distinct ID exceeds threshold (16 > 15) -> blocked as OBJECT_ENUMERATION
    enum_res = client.get(f"/users/{settings.OBJECT_ENUM_THRESHOLD + 1}", headers={"User-Agent": "Mozilla/5.0"})
    assert enum_res.status_code == 403
    data = enum_res.json()
    assert data["attack_type"] == "OBJECT_ENUMERATION"
    assert data["action"] == "BLOCK"


def test_agentic_guard_blocks_missing_obligations_and_allows_satisfied():
    """Agentic/MCP requests missing obligations return 403 AGENT_OBLIGATION_BYPASS; satisfied obligations pass."""
    blocked = client.post(
        "/mcp/tools/execute",
        headers={
            "User-Agent": "LangGraph/1.0",
            "X-Agent-Id": "agent-007",
            "X-Delegated-User": "alice",
            "X-Obligations": "authz_verified",
        },
    )
    assert blocked.status_code == 403
    assert blocked.json()["attack_type"] == "AGENT_OBLIGATION_BYPASS"

    token = sign_obligation_token(
        agent_id="agent-007",
        delegated_user="alice",
        obligations=["authz_verified", "dlp_scanned", "human_approved"],
        secret=settings.AGENTIC_ATTESTATION_SECRET,
        ttl_seconds=settings.AGENTIC_OBLIGATION_TTL_SECONDS,
    )
    allowed = client.post(
        "/mcp/tools/execute",
        headers={
            "User-Agent": "LangGraph/1.0",
            "X-Agent-Id": "agent-007",
            "X-Delegated-User": "alice",
            "X-Obligation-Token": token,
        },
    )
    assert allowed.status_code == 200
    assert allowed.json()["status"] == "executed"


def test_sarif_report_and_soc_api_key_enforcement(monkeypatch):
    """SARIF endpoint returns valid 2.1.0 JSON and SOC endpoints enforce SOC_API_KEY when set."""
    # Trigger at least one threat first so SARIF results are populated
    client.get("/data", params={"id": "1' OR '1'='1' --"}, headers={"User-Agent": "Mozilla/5.0"})

    monkeypatch.setattr(settings, "SOC_API_KEY", "test-soc-secret-300")

    # Missing key -> 401
    assert client.get("/stats").status_code == 401
    assert client.get("/events").status_code == 401
    assert client.get("/reports/sarif").status_code == 401

    # Valid X-SOC-API-Key -> 200
    sarif_res = client.get("/reports/sarif", headers={"X-SOC-API-Key": "test-soc-secret-300"})
    assert sarif_res.status_code == 200
    sarif = sarif_res.json()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    assert len(sarif["runs"][0]["results"]) >= 1

    # Valid Authorization: Bearer -> 200
    stats_res = client.get("/stats", headers={"Authorization": "Bearer test-soc-secret-300"})
    assert stats_res.status_code == 200
