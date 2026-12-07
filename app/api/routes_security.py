import hmac
from fastapi import APIRouter, Request, Depends, Form
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from app.config import settings, verify_password
from app.database import get_db
from app.security.ip_utils import resolve_client_ip
from app.services.detection_service import detection_service

router = APIRouter(tags=["Security Operations"])


@router.post("/analyze")
async def analyze_request(request: Request, db: Session = Depends(get_db)):
    body_bytes = await request.body()
    request_id = request.headers.get("x-request-id", "REQ-ANALYSIS")

    result = await detection_service.inspect_and_log_request(
        request=request,
        request_body_bytes=body_bytes,
        request_id=request_id,
        db=db,
    )
    return result


@router.get("/data")
def get_data():
    return {"data": "Sensitive API response 🔐", "classification": "ALLOW"}


@router.post("/login")
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    ip = resolve_client_ip(request, settings.TRUSTED_PROXIES)

    valid_user = hmac.compare_digest(username, settings.DEMO_USER_USERNAME)
    valid_pass = verify_password(password, settings.DEMO_USER_PASSWORD_HASH)

    if valid_user and valid_pass:
        return {"message": "Login successful ✅"}

    # Failed login handling (tracked by IP and optional principal)
    principal_id = request.headers.get("x-principal-id") or f"user:{username}"
    detection_service.record_failed_login(ip, principal_id=principal_id)

    return JSONResponse(
        status_code=401,
        content={"error": "Invalid credentials", "login_status": "FAILED"},
    )


@router.get("/test")
def test_endpoint():
    return {"message": "API Security Platform operational ✅"}


@router.get("/users/{user_id}")
def get_user_by_id(user_id: str):
    return {
        "user_id": user_id,
        "username": f"user_{user_id}",
        "role": "standard",
    }


@router.get("/orders/{order_id}")
def get_order_by_id(order_id: str):
    return {
        "order_id": order_id,
        "status": "completed",
        "total": 49.99,
    }


@router.get("/admin/users")
def admin_users():
    return {"users": ["admin", "analyst"], "scope": "admin"}


@router.get("/exports/users")
def export_users():
    return {"exported": 2, "format": "json"}


@router.post("/mcp/tools/execute")
async def mcp_execute_tool(request: Request):
    return {
        "status": "executed",
        "agent_id": request.headers.get("x-agent-id"),
        "delegated_user": request.headers.get("x-delegated-user"),
    }


@router.get("/api/v1/legacy", deprecated=True)
def legacy_v1_endpoint():
    return {"status": "deprecated_v1", "warning": "Migrate to /data"}
