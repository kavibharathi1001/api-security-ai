from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_xss_detection():
    response = client.get("/data", params={"q": "<script>alert('xss')</script>"}, headers={"User-Agent": "Mozilla/5.0"})
    assert response.status_code == 403
    data = response.json()
    assert data["threat_detected"] is True
    assert data["attack_type"] == "XSS"
    assert data["action"] == "BLOCK"
