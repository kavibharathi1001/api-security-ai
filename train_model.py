import argparse
import os
import tempfile
from collections import defaultdict
from typing import List, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

FEATURE_COLUMNS: List[str] = [
    "req_per_sec",
    "burst_rate",
    "payload_size",
    "failed_logins",
    "distinct_object_ids",
    "error_ratio",
]


def generate_synthetic_baseline(n_samples: int = 1000, seed: int = 42) -> np.ndarray:
    """Generate synthetic normal API traffic baseline across the 6 behavioral features."""
    rng = np.random.default_rng(seed)
    n_main = int(n_samples * 0.8)
    n_base = n_samples - n_main

    parts = []
    if n_main > 0:
        main_req = np.clip(rng.normal(loc=6.0, scale=4.5, size=n_main), 1, 22)
        main_burst = np.minimum(main_req, np.clip(rng.normal(loc=3.5, scale=2.5, size=n_main), 1, 12))
        main_payload = np.clip(rng.normal(loc=100.0, scale=95.0, size=n_main), 0, 400)
        main_failed = rng.choice([0.0, 1.0], size=n_main, p=[0.95, 0.05])
        main_distinct = rng.integers(0, 5, size=n_main).astype(float)
        main_err_ratio = np.clip(rng.normal(loc=0.03, scale=0.04, size=n_main), 0.0, 0.15)
        parts.append(
            np.column_stack([main_req, main_burst, main_payload, main_failed, main_distinct, main_err_ratio])
        )

    if n_base > 0:
        base_req = rng.integers(1, 5, size=n_base).astype(float)
        base_burst = np.minimum(base_req, rng.integers(1, 4, size=n_base).astype(float))
        base_payload = rng.integers(0, 80, size=n_base).astype(float)
        base_failed = np.zeros(n_base)
        base_distinct = rng.integers(0, 2, size=n_base).astype(float)
        base_err_ratio = np.zeros(n_base)
        parts.append(
            np.column_stack([base_req, base_burst, base_payload, base_failed, base_distinct, base_err_ratio])
        )

    return np.vstack(parts)


def load_benign_features_from_db(db_url: Optional[str] = None) -> np.ndarray:
    """Load real benign ALLOW / NORMAL events from security_events and derive 6-feature vectors."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.config import settings
    from app.models.security_event import SecurityEvent

    target_url = db_url or settings.DATABASE_URL
    connect_args = {"check_same_thread": False} if target_url.startswith("sqlite") else {}
    engine = create_engine(target_url, connect_args=connect_args)
    Session = sessionmaker(bind=engine)
    db = Session()
    try:
        rows = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.action == "ALLOW", SecurityEvent.attack_type == "NORMAL")
            .order_by(SecurityEvent.timestamp.asc())
            .all()
        )
    except Exception:
        return np.empty((0, len(FEATURE_COLUMNS)), dtype=float)
    finally:
        db.close()
        engine.dispose()

    if not rows:
        return np.empty((0, len(FEATURE_COLUMNS)), dtype=float)

    ip_times = defaultdict(list)
    vectors = []
    for row in rows:
        ts = row.timestamp.timestamp() if row.timestamp else 0.0
        ip = row.ip_address or "127.0.0.1"
        recent_60 = [t for t in ip_times[ip] if (ts - t) < 60]
        recent_60.append(ts)
        ip_times[ip] = recent_60

        req_per_sec = float(min(25, len(recent_60)))
        burst_rate = float(min(15, len([t for t in recent_60 if (ts - t) < 10])))
        payload_size = float(min(400, len(row.endpoint or "") * 4))
        failed_logins = 0.0
        distinct_ids = 1.0 if ("/users/" in (row.endpoint or "") or "/orders/" in (row.endpoint or "")) else 0.0
        error_ratio = 0.0 if (row.status_code or 200) < 400 else 0.1

        vectors.append([req_per_sec, burst_rate, payload_size, failed_logins, distinct_ids, error_ratio])

    return np.array(vectors, dtype=float)


def train_and_save(
    from_db: bool = False,
    min_samples: int = 200,
    output_path: str = "model.pkl",
    db_url: Optional[str] = None,
) -> dict:
    real_count = 0
    synthetic_count = 0

    if from_db:
        real_data = load_benign_features_from_db(db_url=db_url)
        real_count = len(real_data)
        if real_count >= min_samples:
            data = real_data
            synthetic_count = 0
        else:
            needed = max(1, min_samples - real_count)
            synth_data = generate_synthetic_baseline(n_samples=needed, seed=42)
            synthetic_count = len(synth_data)
            data = np.vstack([real_data, synth_data]) if real_count > 0 else synth_data
        print(f"📊 Training source (--from-db): real={real_count}, synthetic={synthetic_count}, total={len(data)}")
    else:
        data = generate_synthetic_baseline(n_samples=1000, seed=42)
        synthetic_count = len(data)

    df = pd.DataFrame(data, columns=FEATURE_COLUMNS)
    model = Pipeline([
        ("scaler", StandardScaler()),
        ("iforest", IsolationForest(contamination=0.01, random_state=42)),
    ])
    model.fit(df)

    abs_output = os.path.abspath(output_path)
    out_dir = os.path.dirname(abs_output) or "."
    os.makedirs(out_dir, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(prefix=".model_tmp_", suffix=".pkl", dir=out_dir)
    os.close(fd)
    try:
        joblib.dump(
            {
                "model": model,
                "features": FEATURE_COLUMNS,
                "version": "3.1.0",
            },
            tmp_path,
        )
        os.replace(tmp_path, abs_output)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise

    print(f"✅ 6-feature ML IsolationForest pipeline saved atomically to '{output_path}'")
    return {
        "real_samples": real_count,
        "synthetic_samples": synthetic_count,
        "total_samples": len(data),
        "output": abs_output,
    }


def main():
    parser = argparse.ArgumentParser(description="Train 6-feature IsolationForest API Anomaly Detection pipeline.")
    parser.add_argument("--from-db", action="store_true", help="Load benign ALLOW/NORMAL events from DATABASE_URL.")
    parser.add_argument("--min-samples", type=int, default=200, help="Minimum samples before blending synthetic baseline.")
    parser.add_argument("--output", type=str, default="model.pkl", help="Output path for serialized model pipeline.")
    args = parser.parse_args()
    train_and_save(from_db=args.from_db, min_samples=args.min_samples, output_path=args.output)


if __name__ == "__main__":
    main()
