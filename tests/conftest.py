import pytest
from app.main import detection_service

@pytest.fixture(autouse=True)
def reset_security_state():
    # Reset in-memory sliding window state before each test
    detection_service.behavior_detector.ip_timestamps.clear()
    detection_service.behavior_detector.ip_failed_logins.clear()
    yield
    detection_service.behavior_detector.ip_timestamps.clear()
    detection_service.behavior_detector.ip_failed_logins.clear()
