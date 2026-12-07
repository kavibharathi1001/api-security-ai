import pytest
from app.config import settings
from app.main import detection_service


@pytest.fixture(autouse=True)
def reset_security_state():
    # Isolate tests from local .env overrides while keeping deterministic DB writes
    orig_sync = settings.SYNC_AUDIT_LOGGING
    orig_soc_key = settings.SOC_API_KEY
    orig_trusted = settings.TRUSTED_PROXIES
    orig_redact = settings.PII_REDACT_MODE
    orig_req_signed = settings.AGENTIC_REQUIRE_SIGNED_OBLIGATIONS

    settings.SYNC_AUDIT_LOGGING = True
    settings.SOC_API_KEY = None
    settings.TRUSTED_PROXIES = ""
    settings.PII_REDACT_MODE = False
    settings.AGENTIC_REQUIRE_SIGNED_OBLIGATIONS = True
    detection_service.behavior_detector.clear_state()
    yield
    detection_service.behavior_detector.clear_state()
    settings.SYNC_AUDIT_LOGGING = orig_sync
    settings.SOC_API_KEY = orig_soc_key
    settings.TRUSTED_PROXIES = orig_trusted
    settings.PII_REDACT_MODE = orig_redact
    settings.AGENTIC_REQUIRE_SIGNED_OBLIGATIONS = orig_req_signed
