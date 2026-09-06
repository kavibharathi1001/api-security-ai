from app.security.behavior_detector import BehaviorDetector

def test_bot_detection():
    detector = BehaviorDetector()
    extracted = {
        "ip": "127.0.0.1",
        "endpoint": "/data",
        "user_agent": "sqlmap/1.4.2#stable",
        "headers": {}
    }
    res = detector.detect(extracted)
    assert res["detected"] is True
    assert res["attack_type"] == "BOT"
    assert res["confidence"] > 0.7
