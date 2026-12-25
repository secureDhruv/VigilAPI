import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from config import settings
from dependencies import get_db, rate_limiter
from models.api_endpoint import ApiEndpoint
from models.scan import Scan, ScanFinding
from models.user import User
from schemas.scanner import (
    FindingResponse,
    ScanRequest,
    ScanRunResponse,
    ScanSummaryResponse,
)
from services.auth_service import get_current_user
from services.scanner_service import scan_endpoint
from services.ssrf_guard import UnsafeURLError, validate_and_resolve_url

router = APIRouter(prefix="/scanner", tags=["scanner"])


def _finding_to_response(finding: ScanFinding) -> FindingResponse:
    try:
        issues = json.loads(finding.issues_json)
        if not isinstance(issues, list):
            issues = []
    except json.JSONDecodeError:
        issues = []

    return FindingResponse(
        path=finding.endpoint_path,
        method=finding.method,
        documented=finding.is_documented,
        status_code=finding.status_code,
        risk_score=finding.risk_score,
        severity=finding.severity,
        issues=[str(i) for i in issues],
        non_destructive_probe=True,
        error=finding.error,
    )


@router.post("/run", response_model=ScanRunResponse)
def run_scan(
    data: ScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rate_limiter.check(
        f"scanner:user:{current_user.id}",
        settings.rate_limit_scan_per_minute,
    )

    try:
        validated_base, _ = validate_and_resolve_url(
            data.base_url,
            allow_private=settings.allow_private_targets,
        )
    except UnsafeURLError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    base = validated_base.rstrip("/")
    endpoints = (
        db.query(ApiEndpoint)
        .filter(ApiEndpoint.user_id == current_user.id)
        .all()
    )

    results = [
        scan_endpoint(base, ep.path, ep.method, ep.is_documented)
        for ep in endpoints
    ]
    results.sort(key=lambda r: r["risk_score"], reverse=True)
    highest_risk = results[0]["risk_score"] if results else 0

    scan = Scan(
        user_id=current_user.id,
        target_base_url=base,
        endpoints_scanned=len(results),
        highest_risk=highest_risk,
    )
    db.add(scan)
    db.flush()

    for res in results:
        db.add(
            ScanFinding(
                scan_id=scan.id,
                endpoint_path=res["path"],
                method=res["method"],
                is_documented=res["documented"],
                status_code=res["status_code"],
                risk_score=res["risk_score"],
                severity=res["severity"],
                issues_json=json.dumps(res["issues"]),
                error=res["error"],
            )
        )

    db.commit()
    db.refresh(scan)

    return ScanRunResponse(
        scan_id=scan.id,
        target=scan.target_base_url,
        endpoints_scanned=scan.endpoints_scanned,
        highest_risk=scan.highest_risk,
        created_at=scan.created_at,
        results=[FindingResponse(**res) for res in results],
    )


@router.get("/history", response_model=list[ScanSummaryResponse])
def list_scans(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .all()
    )
    return [
        ScanSummaryResponse(
            scan_id=s.id,
            target=s.target_base_url,
            endpoints_scanned=s.endpoints_scanned,
            highest_risk=s.highest_risk,
            created_at=s.created_at,
        )
        for s in scans
    ]


@router.get("/history/{scan_id}", response_model=ScanRunResponse)
def get_scan_detail(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = (
        db.query(Scan)
        .filter(Scan.id == scan_id, Scan.user_id == current_user.id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings = (
        db.query(ScanFinding)
        .filter(ScanFinding.scan_id == scan.id)
        .order_by(ScanFinding.risk_score.desc(), ScanFinding.id.asc())
        .all()
    )

    return ScanRunResponse(
        scan_id=scan.id,
        target=scan.target_base_url,
        endpoints_scanned=scan.endpoints_scanned,
        highest_risk=scan.highest_risk,
        created_at=scan.created_at,
        results=[_finding_to_response(f) for f in findings],
    )
