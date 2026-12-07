import os
import joblib
import pandas as pd
from typing import Dict, Any
from app.config import settings

class AnomalyDetector:
    def __init__(self):
        self.model = None
        self.feature_names = ["req_per_sec", "failed_logins", "payload_size"]
        self.load_model()

    def load_model(self):
        try:
            model_path = settings.MODEL_PATH
            if os.path.exists(model_path):
                data = joblib.load(model_path)
                if isinstance(data, dict):
                    self.model = data.get("model")
                    self.feature_names = data.get("features", self.feature_names)
                else:
                    self.model = data
                print("✅ ML IsolationForest anomaly model loaded successfully")
            else:
                print(f"⚠️ ML Model file '{model_path}' not found. Operating in rule fallback mode.")
        except Exception as e:
            print(f"⚠️ Failed to load ML Model: {e}. Falling back to rule engine.")
            self.model = None

    def detect(self, extracted_features: Dict[str, Any]) -> Dict[str, Any]:
        if self.model is None:
            return {
                "is_anomaly": False,
                "model_label": 1,
                "model_score": 0.0,
                "status": "fallback_rule_only",
                "evidence": []
            }

        try:
            req_rate = extracted_features.get("request_rate", 0)
            failed_auth = extracted_features.get("failed_auth_count", 0)
            payload_size = extracted_features.get("payload_size", 0)

            input_df = pd.DataFrame([{
                "req_per_sec": req_rate,
                "failed_logins": failed_auth,
                "payload_size": payload_size
            }])

            # Match trained model feature names if available
            if hasattr(self.model, "feature_names_in_"):
                input_df = input_df.reindex(columns=self.model.feature_names_in_, fill_value=0)

            prediction = self.model.predict(input_df)[0]
            is_anomaly = bool(prediction == -1)

            # IsolationForest decision_function: negative for outliers, positive for inliers
            score = 0.0
            if is_anomaly:
                if hasattr(self.model, "decision_function"):
                    raw_score = float(self.model.decision_function(input_df)[0])
                    score = round(min(1.0, max(0.5, 0.5 + abs(min(0.0, raw_score)) * 2)), 2)
                else:
                    score = 0.80

            evidence = []
            if is_anomaly:
                evidence.append(f"Statistical traffic anomaly detected by ML IsolationForest model (Anomaly Score: {score})")

            return {
                "is_anomaly": is_anomaly,
                "model_label": int(prediction),
                "model_score": score,
                "status": "active",
                "evidence": evidence
            }
        except Exception as e:
            print(f"⚠️ Error during ML prediction: {e}")
            return {
                "is_anomaly": False,
                "model_label": 1,
                "model_score": 0.0,
                "status": "error_fallback",
                "evidence": []
            }
