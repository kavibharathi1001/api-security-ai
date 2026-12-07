import hashlib
import hmac
import os
from typing import Optional
from dotenv import load_dotenv
from pydantic import ConfigDict
from pydantic_settings import BaseSettings

load_dotenv(override=False)


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 and return 'salt_hex$hash_hex'."""
    salt_bytes = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 100_000)
    return f"{salt_bytes.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a 'salt_hex$hash_hex' PBKDF2 hash in constant time."""
    if not stored_hash or "$" not in stored_hash:
        return False
    salt_hex, expected_hex = stored_hash.split("$", 1)
    try:
        salt_bytes = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    computed_hex = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 100_000).hex()
    return hmac.compare_digest(computed_hex, expected_hex)


class Settings(BaseSettings):
    APP_NAME: str = "AI API Security Platform"
    APP_VERSION: str = "3.1.0"
    APP_ENV: str = os.getenv("APP_ENV", os.getenv("ENVIRONMENT", "development"))
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")

    # Database - Default to local SQLite fallback if PostgreSQL is not specified
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "sqlite:///./api_security.db",
    )

    # Redis & Async Audit Logging
    REDIS_URL: Optional[str] = os.getenv("REDIS_URL") or None
    SYNC_AUDIT_LOGGING: bool = os.getenv("SYNC_AUDIT_LOGGING", "false").lower() in ("1", "true", "yes")

    # Proxy Trust & SOC Auth
    TRUSTED_PROXIES: str = os.getenv("TRUSTED_PROXIES", "")
    SOC_API_KEY: Optional[str] = os.getenv("SOC_API_KEY") or None

    # Cryptographic Agentic Obligation Attestation (v3.1)
    AGENTIC_ATTESTATION_SECRET: str = os.getenv(
        "AGENTIC_ATTESTATION_SECRET",
        "dev-agentic-attestation-secret-change-in-prod",
    )
    AGENTIC_REQUIRE_SIGNED_OBLIGATIONS: bool = os.getenv(
        "AGENTIC_REQUIRE_SIGNED_OBLIGATIONS", "true"
    ).lower() in ("1", "true", "yes")
    AGENTIC_OBLIGATION_TTL_SECONDS: int = int(os.getenv("AGENTIC_OBLIGATION_TTL_SECONDS", "300"))

    # Inline PII DLP Redaction (v3.1)
    PII_REDACT_MODE: bool = os.getenv("PII_REDACT_MODE", "false").lower() in ("1", "true", "yes")

    # Demo Login Auth (PBKDF2 hashed, never plaintext in route handlers)
    DEMO_USER_USERNAME: str = os.getenv("DEMO_USER_USERNAME", "admin")
    DEMO_USER_PASSWORD_HASH: str = os.getenv("DEMO_USER_PASSWORD_HASH") or hash_password(
        os.getenv("DEMO_USER_PASSWORD", "password123"),
        salt=b"api-sec-demo-salt",
    )

    # API Keys
    API_KEYS: dict = {
        "user1-key": "Normal User",
        "admin-key": "Admin User",
    }

    # Rate Limiting, Brute Force & Enumeration Thresholds
    REQUEST_RATE_THRESHOLD: int = int(os.getenv("REQUEST_RATE_THRESHOLD", os.getenv("RATE_LIMIT_THRESHOLD", "30")))  # req/min
    BURST_RATE_THRESHOLD: int = int(os.getenv("BURST_RATE_THRESHOLD", os.getenv("BURST_THRESHOLD", "15")))           # req/10sec
    BRUTE_FORCE_THRESHOLD: int = int(os.getenv("BRUTE_FORCE_THRESHOLD", os.getenv("FAILED_AUTH_THRESHOLD", "5")))  # failed logins
    OBJECT_ENUM_THRESHOLD: int = int(os.getenv("OBJECT_ENUM_THRESHOLD", "15"))  # distinct object IDs / 60s

    # Policy Risk Thresholds (0 - 100)
    RISK_THRESHOLD_MEDIUM: int = int(float(os.getenv("RISK_THRESHOLD_MEDIUM", os.getenv("RISK_THRESHOLD_MONITOR", "30"))))  # MONITOR
    RISK_THRESHOLD_HIGH: int = int(float(os.getenv("RISK_THRESHOLD_HIGH", os.getenv("RISK_THRESHOLD_BLOCK", "60"))))        # BLOCK / CHALLENGE
    RISK_THRESHOLD_CRITICAL: int = int(float(os.getenv("RISK_THRESHOLD_CRITICAL", "80")))                                   # BLOCK

    # ML Model, OpenAPI Spec & SIEM Webhook
    MODEL_PATH: str = os.getenv("MODEL_PATH", "model.pkl")
    OPENAPI_SPEC_PATH: str = os.getenv("OPENAPI_SPEC_PATH", "")
    ALERT_WEBHOOK_URL: Optional[str] = os.getenv("ALERT_WEBHOOK_URL") or None

    model_config = ConfigDict(env_file=".env", extra="ignore")


settings = Settings()
