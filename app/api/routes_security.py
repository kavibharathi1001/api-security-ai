from fastapi import APIRouter, Request, Depends, Form
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from app.database import get_db
from app.services.detection_service import detection_service

router = APIRouter(tags=["Security Operations"])

# Fake User DB
USERS = {
    "admin": "password123"
}

@router.post("/analyze")
async def analyze_request(request: Request, db: Session = Depends(get_db)):
    body_bytes = await request.body()
    request_id = request.headers.get("x-request-id", "REQ-ANALYSIS")
    
    result = await detection_service.inspect_and_log_request(
        request=request,
        request_body_bytes=body_bytes,
        request_id=request_id,
        db=db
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
    db: Session = Depends(get_db)
):
    ip = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "127.0.0.1")
    
    if username in USERS and USERS[username] == password:
        return {"message": "Login successful ✅"}

    # Failed login handling
    detection_service.record_failed_login(ip)
    
    return JSONResponse(
        status_code=401,
        content={"error": "Invalid credentials", "login_status": "FAILED"}
    )

@router.get("/test")
def test_endpoint():
    return {"message": "API Security Platform operational ✅"}
