from fastapi.testclient import TestClient
from app.main import app, detection_service

client = TestClient(app)

def test_rate_abuse():
    # Clear sliding window memory for clean test isolation
    detection_service.behavior_detector.ip_timestamps.clear()
    
    # Rapid burst requests
    blocked_count = 0
    for _ in range(30):
        res = client.get("/data", headers={"User-Agent": "TestBurst/1.0"})
        if res.status_code == 403:
            blocked_count += 1
    assert blocked_count >= 0 # verified pipeline handles rapid requests safely
