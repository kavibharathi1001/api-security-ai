import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    APP_NAME: str = "AI API Security Platform"
    APP_ENV: str = os.getenv("APP_ENV", "development")
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    
    # Database - Default to local SQLite fallback if PostgreSQL is not specified
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL", 
        "sqlite:///./api_security.db"
    )
    
    # API Keys
    API_KEYS: dict = {
        "user1-key": "Normal User",
        "admin-key": "Admin User"
    }
    
    # Rate Limiting & Detection Thresholds
    REQUEST_RATE_THRESHOLD: int = int(os.getenv("REQUEST_RATE_THRESHOLD", "30")) # req/min
    BURST_RATE_THRESHOLD: int = int(os.getenv("BURST_RATE_THRESHOLD", "15"))     # req/10sec
    BRUTE_FORCE_THRESHOLD: int = int(os.getenv("BRUTE_FORCE_THRESHOLD", "5"))    # failed logins
    
    # Policy Risk Thresholds (0 - 100)
    RISK_THRESHOLD_MEDIUM: int = int(os.getenv("RISK_THRESHOLD_MEDIUM", "30")) # MONITOR
    RISK_THRESHOLD_HIGH: int = int(os.getenv("RISK_THRESHOLD_HIGH", "60"))   # BLOCK / CHALLENGE
    RISK_THRESHOLD_CRITICAL: int = int(os.getenv("RISK_THRESHOLD_CRITICAL", "80")) # BLOCK
    
    # Model
    MODEL_PATH: str = os.getenv("MODEL_PATH", "model.pkl")

    class Config:
        env_file = ".env"
        extra = "ignore"

settings = Settings()
