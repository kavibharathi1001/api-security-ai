from app.security.risk_engine import RiskEngine

def test_risk_engine():
    engine = RiskEngine()
    sig_res = {
        "detected": True,
        "attack_type": "SQL_INJECTION",
        "confidence": 0.95,
        "evidence": ["SQL UNION SELECT payload detected"]
    }
    beh_res = {"detected": False}
    anom_res = {"is_anomaly": True, "model_score": 0.8}
    
    result = engine.calculate_risk(sig_res, beh_res, anom_res)
    assert result["risk_score"] >= 80
    assert result["severity"] == "CRITICAL"
    assert result["attack_type"] == "SQL_INJECTION"
