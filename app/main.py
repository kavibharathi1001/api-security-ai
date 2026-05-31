from fastapi import FastAPI, Request
from app.detector import AttackDetector
from app.logger import RequestLogger
from app.limiter import RateLimiter

from fastapi import FastAPI, Request, Form

from fastapi import FastAPI, Request, Form
from fastapi.responses import JSONResponse

from app.detector import AttackDetector
from app.logger import RequestLogger
from app.limiter import RateLimiter

from app.ml_model import is_anomaly

from app.ai_model import predict_attack

from app.logger_ai import log_data
import numpy as np

import joblib

import pandas as pd

data = joblib.load("model.pkl")

# Support both formats safely
if isinstance(data, dict):
    model = data["model"]
    feature_names = data["features"]
else:
    model = data
    feature_names = []

feature_names = ["req_per_sec", "failed_logins", "payload_size"]

#api keys

API_KEYS = {
    "user1-key": "Normal User",
    "admin-key": "Admin"
}
# 📊 Global stats
stats = {
    "total_requests": 0,
    "attacks": 0,
    "blocked": 0,
    "unique_ips": set(),   # ✅ store IPs
    "attack_types": {
        "bot": 0,
        "brute_force": 0,
        "ddos": 0,
        "unknown": 0
    }
}

stats["attack_types"] = {
    "bot": 0,
    "brute_force": 0,
    "ddos": 0,
    "unknown": 0
}

def ensure_keys():
    if "attacks" not in stats:
        stats["attacks"] = 0
    if "blocked" not in stats:
        stats["blocked"] = 0
    if "attack_types" not in stats:
        stats["attack_types"] = {
            "bot": 0,
            "brute_force": 0,
            "ddos": 0,
            "unknown": 0
        }

# 🚀 App init
app = FastAPI()

# 👤 Fake user DB
USERS = {
    "admin": "password123"
}

# 🔧 Components
detector = AttackDetector()
logger = RequestLogger()
limiter = RateLimiter()


# 🔐 SECURITY MIDDLEWARE
from app.model import predict_attack
import time

@app.middleware("http")
async def security_layer(request: Request, call_next):

    # skip safe endpoints
    if request.url.path in ["/", "/favicon.ico", "/stats"]:
        return await call_next(request)

    ensure_keys()

    ip = request.client.host
    stats["total_requests"] += 1

    client_ip = request.headers.get("x-forwarded-for", request.client.host)

    # 🔥 AI Feature Extraction (IMPROVED)
    requests_list = logger.log(ip)

    request_rate = len(requests_list) * 10      # 🔥 amplify signal
    payload_size = len(await request.body()) * 5
    failed_logins = 1 if "login" in request.url.path else 0

    features = [request_rate, payload_size, failed_logins]

    # Convert to DataFrame
    # ------------------ FIX START ------------------

    # Convert features → DataFrame
    input_df = pd.DataFrame([features])

    # ⚠️ CRITICAL: force same columns & order as training
    if hasattr(model, "feature_names_in_"):
        input_df = input_df.reindex(columns=model.feature_names_in_, fill_value=0)
    else:
        # fallback if model doesn't store names
        input_df = input_df.reindex(columns=feature_names, fill_value=0)

    # Predict
    prediction = model.predict(input_df)

# ------------------ FIX END ------------------


    user_agent = request.headers.get("user-agent", "").lower()

    print("MODEL OUTPUT:", prediction)

    # ✅ AI + RULE COMBINED DETECTION
    if prediction[0] == -1 or request_rate > 50 or "bot" in user_agent:

        print(f"🚨 BLOCKED: {prediction}, UA={user_agent}")

        stats["attacks"] += 1
        stats["blocked"] += 1
        stats["unique_ips"].add(client_ip)

        # classify type
        if "bot" in user_agent:
            stats["attack_types"]["bot"] += 1
        else:
            stats["attack_types"]["unknown"] += 1

        return JSONResponse(
            status_code=403,
            content={"message": "Blocked by AI Security"}
        )

    start_time = time.time()

    # API KEY CHECK
    api_key = request.headers.get("x-api-key")

    if api_key != "user1-key":
        print("🚨 INVALID API KEY BLOCKED")

        stats["attacks"] += 1
        stats["attack_types"]["bot"] += 1
        stats["blocked"] += 1

        return JSONResponse(
            status_code=403,
            content={"error": "Invalid API Key"}
        )

    # RATE LIMIT (already counted above)
    requests_list = logger.log(ip)

    response = await call_next(request)

    response_time = (time.time() - start_time) * 1000

    # 🤖 LOGGING ONLY (NO BLOCK HERE)
    if prediction[0] == -1:
        print(f"🚨 AI DETECTED (POST): {prediction}")
        log_data(len(requests_list), response_time, int(prediction[0]))

    return response


def ensure_keys():
    if "total_requests" not in stats:
        stats["total_requests"] = 0

    if "attacks" not in stats:
        stats["attacks"] = 0

    if "blocked" not in stats:
        stats["blocked"] = 0

    if "unique_clients" not in stats:
        stats["unique_clients"] = set()

    # 🔥 FIX: ensure nested keys ALSO exist
    if "attack_types" not in stats:
        stats["attack_types"] = {}

    attack_types = stats["attack_types"]

    if "bot" not in attack_types:
        attack_types["bot"] = 0

    if "brute_force" not in attack_types:
        attack_types["brute_force"] = 0

    if "ddos" not in attack_types:
        attack_types["ddos"] = 0

    if "unknown" not in attack_types:
        attack_types["unknown"] = 0




# 🏠 HOME
@app.get("/")
def home():
    return {"status": "Secure API running ✅"}


# 🔐 PROTECTED API
@app.get("/data")
def get_data():
    return {"data": "Sensitive API response 🔐"}


# 🔑 LOGIN ENDPOINT
@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = request.client.host
    stats["unique_ips"].add(ip)   # ✅ ADD THIS
    stats["total_requests"] += 1
    

    if username in USERS and USERS[username] == password:
        return {"message": "Login successful ✅"}

    # ❌ Failed login
    logger.log_failed_login(ip)

    if logger.get_failed_logins(ip) > 5:
        return {"error": "🚫 Too many failed attempts. IP blocked"}

    return {"error": "Invalid credentials"}


# 📊 STATS API 
@app.get("/stats")
def get_stats():
    return {
        "total_requests": stats["total_requests"],
        "attacks": stats["attacks"],
        "blocked": stats["blocked"],
        "unique_ips": len(stats["unique_ips"]),  # ✅ correct now
        "attack_types": stats.get("attack_types", {})
    }

@app.get("/test")
async def test_api():
    return {"message": "API working"}