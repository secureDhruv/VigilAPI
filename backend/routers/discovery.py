import logging

import requests
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from config import settings
from dependencies import get_db, rate_limiter
from models.api_endpoint import ApiEndpoint
from models.user import User
from schemas.discovery import (
    EndpointResponse,
    ManualEndpointInput,
    ReportObservedResponse,
    SpecScanResponse,
    SpecUrlInput,
)
from services.auth_service import get_current_user
from services.discovery_service import extract_endpoints, fetch_openapi_spec
from services.ssrf_guard import UnsafeURLError

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/discovery", tags=["discovery"])


@router.post("/scan-spec", response_model=SpecScanResponse)
def scan_spec(
    data: SpecUrlInput,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rate_limiter.check(
        f"discovery:user:{current_user.id}",
        settings.rate_limit_discovery_per_minute,
    )

    try:
        spec = fetch_openapi_spec(data.spec_url)
    except UnsafeURLError as exc:
        logger.warning("Blocked unsafe spec URL for user %s: %s", current_user.id, exc)
        raise HTTPException(status_code=400, detail=str(exc))
    except requests.RequestException as exc:
        logger.warning("Failed to fetch spec URL for user %s: %s", current_user.id, exc)
        raise HTTPException(status_code=502, detail="Could not reach specification URL")
    except ValueError as exc:
        logger.warning("Invalid OpenAPI spec for user %s: %s", current_user.id, exc)
        raise HTTPException(status_code=400, detail=str(exc))

    endpoints, skipped_invalid = extract_endpoints(spec)
    existing_keys = {
        (row.path, row.method)
        for row in db.query(ApiEndpoint.path, ApiEndpoint.method)
        .filter(ApiEndpoint.user_id == current_user.id)
        .all()
    }

    newly_added = 0
    for ep in endpoints:
        key = (ep["path"], ep["method"])
        if key not in existing_keys:
            db.add(
                ApiEndpoint(
                    user_id=current_user.id,
                    path=ep["path"],
                    method=ep["method"],
                    is_documented=True,
                    source="spec",
                )
            )
            existing_keys.add(key)
            newly_added += 1

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Concurrent update detected while saving endpoints. Please retry.",
        )

    return SpecScanResponse(
        discovered=len(endpoints),
        newly_added=newly_added,
        skipped_invalid=skipped_invalid,
    )


@router.get("/endpoints", response_model=list[EndpointResponse])
def list_endpoints(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    results = (
        db.query(ApiEndpoint)
        .filter(ApiEndpoint.user_id == current_user.id)
        .order_by(ApiEndpoint.path.asc(), ApiEndpoint.method.asc())
        .all()
    )
    return [
        EndpointResponse(
            id=r.id,
            path=r.path,
            method=r.method,
            documented=r.is_documented,
            source=r.source,
        )
        for r in results
    ]


@router.post("/report-observed", response_model=ReportObservedResponse)
def report_observed(
    data: ManualEndpointInput,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rate_limiter.check(
        f"discovery-report:user:{current_user.id}",
        settings.rate_limit_discovery_per_minute,
    )

    existing = (
        db.query(ApiEndpoint)
        .filter(
            ApiEndpoint.user_id == current_user.id,
            ApiEndpoint.path == data.path,
            ApiEndpoint.method == data.method,
        )
        .first()
    )
    if existing:
        return ReportObservedResponse(message="Already known", shadow=False)

    new_ep = ApiEndpoint(
        user_id=current_user.id,
        path=data.path,
        method=data.method,
        is_documented=False,
        source="manual",
    )
    db.add(new_ep)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return ReportObservedResponse(message="Already known", shadow=False)

    return ReportObservedResponse(
        message="New endpoint recorded — not in official spec",
        shadow=True,
    )
