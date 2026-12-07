import hmac
from typing import Optional
from fastapi import Header, HTTPException, status
from app.config import settings


def verify_soc_auth(
    x_soc_api_key: Optional[str] = Header(default=None, alias="X-SOC-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> None:
    """Enforce X-SOC-API-Key or Bearer token on SOC/admin endpoints when SOC_API_KEY is configured."""
    expected = settings.SOC_API_KEY
    if not expected:
        return

    provided = x_soc_api_key
    if not provided and authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()

    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing SOC API key",
            headers={"WWW-Authenticate": "Bearer"},
        )
