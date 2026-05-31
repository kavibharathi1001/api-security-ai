import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib
import numpy as np

# 🔥 NORMAL TRAFFIC (small values)
normal = np.random.normal(loc=[10, 100, 0], scale=[3, 30, 1], size=(200, 3))

# 🔥 ATTACK TRAFFIC (big abnormal values)
attack = np.random.normal(loc=[80, 800, 2], scale=[10, 100, 1], size=(50, 3))

data = np.vstack([normal, attack])

df = pd.DataFrame(data, columns=["req_per_sec", "payload_size", "failed_logins"])

model = IsolationForest(contamination=0.2)
model.fit(df)

joblib.dump(model, "model.pkl")

print("✅ Model trained successfully")