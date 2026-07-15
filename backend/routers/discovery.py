from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel
from database import SessionLocal
from models.api_endpoint import ApiEndpoint
from services.auth_service import get_current_user
from services.discovery_service import fetch_openapi_spec, extract_endpoints

router = APIRouter(prefix="/discovery", tags=["discovery"])

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

class SpecUrlInput(BaseModel):
    spec_url: str

@router.post("/scan-spec")
def scan_spec(
    data: SpecUrlInput,
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user),
):
    try:
        spec = fetch_openapi_spec(data.spec_url)
    except Exception:
        raise HTTPException(status_code=400, detail="Could not fetch or parse spec URL")

    endpoints = extract_endpoints(spec)
    saved = []
    for ep in endpoints:
        existing = db.query(ApiEndpoint).filter(
            ApiEndpoint.owner_email == current_user,
            ApiEndpoint.path == ep["path"],
            ApiEndpoint.method == ep["method"],
        ).first()
        if not existing:
            new_ep = ApiEndpoint(
                owner_email=current_user,
                path=ep["path"],
                method=ep["method"],
                is_documented=True,
                source="spec",
            )
            db.add(new_ep)
            saved.append(ep)
    db.commit()
    return {"discovered": len(endpoints), "newly_added": len(saved)}

@router.get("/endpoints")
def list_endpoints(
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user),
):
    results = db.query(ApiEndpoint).filter(ApiEndpoint.owner_email == current_user).all()
    return [
        {"path": r.path, "method": r.method, "documented": r.is_documented, "source": r.source}
        for r in results
    ]
    
class ManualEndpointInput(BaseModel):
    path: str
    method: str

@router.post("/report-observed")
def report_observed(
    data: ManualEndpointInput,
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user),
):
    existing = db.query(ApiEndpoint).filter(
        ApiEndpoint.owner_email == current_user,
        ApiEndpoint.path == data.path,
        ApiEndpoint.method == data.method.upper(),
    ).first()

    if existing:
        return {"message": "Already known", "shadow": False}

    new_ep = ApiEndpoint(
        owner_email=current_user,
        path=data.path,
        method=data.method.upper(),
        is_documented=False,
        source="manual",
    )
    db.add(new_ep)
    db.commit()
    return {"message": "New endpoint recorded — not in official spec", "shadow": True}