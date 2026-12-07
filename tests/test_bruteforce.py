from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_brute_force_detection():
    # First 5 failed login attempts reach the threshold and return 401
    for i in range(5):
        res = client.post("/login", data={"username": "admin", "password": f"wrong_{i}"})
        assert res.status_code == 401

    # 6th attempt triggers BRUTE_FORCE policy block (403)
    blocked_res = client.post("/login", data={"username": "admin", "password": "wrong_5"})
    assert blocked_res.status_code == 403
    data = blocked_res.json()
    assert data["attack_type"] == "BRUTE_FORCE"
    assert data["action"] == "BLOCK"
