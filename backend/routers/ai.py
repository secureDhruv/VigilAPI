from fastapi import APIRouter, Depends
from pydantic import BaseModel
from services.auth_service import get_current_user
from services.ai_service import explain_findings

router = APIRouter(prefix="/ai", tags=["ai"])

class Finding(BaseModel):
    owasp: str
    issue: str
    detail: str

class ExplainRequest(BaseModel):
    path: str
    method: str
    findings: list[Finding]

@router.post("/explain")
def explain(data: ExplainRequest, current_user: str = Depends(get_current_user)):
    text = explain_findings(data.path, data.method, [f.model_dump() for f in data.findings])
    return {"explanation": text}