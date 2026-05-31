from sklearn.ensemble import IsolationForest
import numpy as np

class AttackDetector:
    def __init__(self):
        self.model = IsolationForest(contamination=0.2)

        # Train with normal traffic
        normal_data = np.array([
            [5, 0, 0.2],
            [10, 1, 0.1],
            [3, 0, 0.3],
            [8, 1, 0.15]
        ])

        self.model.fit(normal_data)

    def predict(self, features):
        result = self.model.predict([features])[0]

        if result == -1:
            return "attack"
        return "normal"

    # 🔥 NEW: classify attack type
    def classify(self, requests_per_min, failed_logins, avg_interval):

        if failed_logins > 5:
            return "Brute Force 🔑"

        if requests_per_min > 30:
            return "DDoS 🔴"

        if avg_interval < 0.05:
            return "Bot Attack 🤖"

        return "Unknown Attack ⚠️"