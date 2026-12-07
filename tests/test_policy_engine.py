from app.security.policy_engine import PolicyEngine

def test_policy_engine():
    engine = PolicyEngine()
    
    high_risk_corr = {
        "risk_score": 85,
        "severity": "CRITICAL",
        "attack_type": "SQL_INJECTION"
    }
    high_res = engine.evaluate(high_risk_corr)
    assert high_res["action"] == "BLOCK"

    low_risk_corr = {
        "risk_score": 10,
        "severity": "LOW",
        "attack_type": "NORMAL"
    }
    low_res = engine.evaluate(low_risk_corr)
    assert low_res["action"] == "ALLOW"
