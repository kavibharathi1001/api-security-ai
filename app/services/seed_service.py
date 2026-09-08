import random
from datetime import datetime, timedelta
from app.database import SessionLocal, init_db
from app.models.security_event import SecurityEvent

def seed_database_if_needed():
    init_db()
    # Real-time backend mode: DB tables initialized. Telemetry is populated dynamically from live traffic.
    return

