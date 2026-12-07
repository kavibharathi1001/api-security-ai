from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_sql_injection():
    response = client.get("/data", params={"id": "1' OR '1'='1' --"}, headers={"User-Agent": "Mozilla/5.0"})
    assert response.status_code == 403
    data = response.json()
    assert data["threat_detected"] is True
    assert data["attack_type"] == "SQL_INJECTION"
    assert data["action"] == "BLOCK"
    assert data["risk_score"] >= 60
