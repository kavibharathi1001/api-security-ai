from fastapi.testclient import TestClient
from app.main import app, detection_service

client = TestClient(app)

def test_normal_request():
    detection_service.behavior_detector.ip_timestamps.clear()
    detection_service.behavior_detector.ip_failed_logins.clear()
    response = client.get("/data", headers={"x-api-key": "user1-key", "User-Agent": "Mozilla/5.0"})
    assert response.status_code == 200
    data = response.json()
    assert "data" in data
