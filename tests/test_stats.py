from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_stats_endpoint():
    res = client.get("/stats")
    assert res.status_code == 200
    stats = res.json()
    assert "total_requests" in stats
    assert "threats_detected" in stats
    assert "attack_types" in stats
