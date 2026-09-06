from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_brute_force_detection():
    # Simulate repeated failed login attempts
    for i in range(6):
        res = client.post("/login", data={"username": "admin", "password": f"wrong_{i}"})
        assert res.status_code == 401
