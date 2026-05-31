import joblib
import pandas as pd
import os

# Load model (correct path)
MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "model.pkl")

model = joblib.load(MODEL_PATH)



def predict_attack(request_count, response_time, failed_logins):
    data = pd.DataFrame([{
        "request_count": request_count,
        "response_time": response_time,
        "failed_logins": failed_logins
    }])
    
    return model.predict(data)

    if prediction[0] == -1:
        return "⚠️ Attack Detected"
    else:
        return "✅ Normal Traffic"