from datetime import datetime

from pydantic import BaseModel, field_validator

from services.ssrf_guard import MAX_URL_LENGTH


class ScanRequest(BaseModel):
    base_url: str  # target you own or are authorized to test

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or len(cleaned) > MAX_URL_LENGTH:
            raise ValueError("base_url must be a valid non-empty URL")
        if not cleaned.lower().startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        return cleaned.rstrip("/")


class FindingResponse(BaseModel):
    path: str
    method: str
    documented: bool
    status_code: int | None
    risk_score: int
    severity: str
    issues: list[str]
    non_destructive_probe: bool = True
    error: str | None = None


class ScanRunResponse(BaseModel):
    scan_id: int
    target: str
    endpoints_scanned: int
    highest_risk: int
    created_at: datetime
    results: list[FindingResponse]


class ScanSummaryResponse(BaseModel):
    scan_id: int
    target: str
    endpoints_scanned: int
    highest_risk: int
    created_at: datetime
