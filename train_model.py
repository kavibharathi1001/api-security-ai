import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

rng = np.random.default_rng(42)

# Normal API traffic baseline (1-20 reqs/min, 0-400B payloads, 0 failed logins)
normal_req = np.clip(rng.normal(loc=6.0, scale=4.5, size=(800, 1)), 1, 22)
normal_payload = np.clip(rng.normal(loc=100.0, scale=95.0, size=(800, 1)), 0, 400)
normal_failed = np.zeros((800, 1))
normal = np.hstack([normal_req, normal_payload, normal_failed])

# Ensure typical single-GET baseline requests (rate=1..4, payload=0..60, failed=0) are well covered
baseline = np.column_stack([
    rng.integers(1, 5, size=200),
    rng.integers(0, 60, size=200),
    np.zeros(200),
])

data = np.vstack([normal, baseline])
df = pd.DataFrame(data, columns=["req_per_sec", "payload_size", "failed_logins"])

model = Pipeline([
    ("scaler", StandardScaler()),
    ("iforest", IsolationForest(contamination=0.01, random_state=42)),
])
model.fit(df)

joblib.dump(model, "model.pkl")

print("✅ Model trained successfully")
