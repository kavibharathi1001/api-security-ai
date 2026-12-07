import numpy as np
from sklearn.ensemble import IsolationForest

# Simple anomaly detection model
model = IsolationForest(contamination=0.1, random_state=42)

# Train with NORMAL traffic (baseline)
# [requests_per_window, invalid_key (0/1)]
train_data = np.array([
    [1, 0],
    [2, 0],
    [3, 0],
    [4, 0],
    [2, 0],
    [1, 0],
    [3, 0],
    [5, 0],
])

model.fit(train_data)


def predict_attack(request_count, invalid_key):
    data = np.array([[request_count, invalid_key]])

    prediction = model.predict(data)

    # -1 = anomaly (attack), 1 = normal
    return prediction[0]