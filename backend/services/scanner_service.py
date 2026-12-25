import logging
import re
from urllib.parse import urlsplit

import requests

from config import settings
from services.ssrf_guard import UnsafeURLError, build_target_url, safe_fetch

logger = logging.getLogger(__name__)

_TRACEBACK_PATTERNS = (
    re.compile(r"traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r"internal exception", re.IGNORECASE),
    re.compile(r"sql syntax|syntax error at or near", re.IGNORECASE),
    re.compile(r"nullpointerexception|stack trace:", re.IGNORECASE),
)

_SENSITIVE_PATH_KEYWORDS = (
    "debug",
    "admin",
    "internal",
    "actuator",
    "metrics",
    ".env",
    "phpinfo",
)

_SAFE_READ_METHODS = frozenset({"GET"})


def _severity_from_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    if score >= 15:
        return "low"
    return "info"


def scan_endpoint(
    base_url: str,
    path: str,
    method: str,
    is_documented: bool,
) -> dict:
    """Run safe, non-destructive OWASP API Top 10 heuristic checks against an endpoint."""
    upper_method = method.upper()
    issues: list[str] = []
    risk_score = 0

    if not is_documented:
        issues.append("API9: Undocumented shadow endpoint not present in OpenAPI spec")
        risk_score += 30

    try:
        target_url = build_target_url(base_url, path)
    except UnsafeURLError as exc:
        return {
            "path": path,
            "method": upper_method,
            "documented": is_documented,
            "status_code": None,
            "risk_score": min(100, risk_score),
            "severity": _severity_from_score(min(100, risk_score)),
            "issues": issues,
            "non_destructive_probe": True,
            "error": str(exc),
        }

    parts = urlsplit(target_url)
    hostname = (parts.hostname or "").lower()
    if parts.scheme.lower() == "http" and hostname not in {"localhost", "127.0.0.1", "::1"}:
        issues.append("API8: Endpoint uses unencrypted HTTP instead of HTTPS")
        risk_score += 10

    # Never send state-mutating methods (POST/PUT/DELETE/PATCH) to live targets
    probe_method = upper_method if upper_method in _SAFE_READ_METHODS else "OPTIONS"

    try:
        status_code, headers, body, _final_url = safe_fetch(
            target_url,
            method=probe_method,
            timeout=settings.request_timeout_seconds,
            max_bytes=settings.max_scan_response_bytes,
            max_redirects=settings.max_redirects,
            allow_private=settings.allow_private_targets,
        )
    except UnsafeURLError as exc:
        return {
            "path": path,
            "method": upper_method,
            "documented": is_documented,
            "status_code": None,
            "risk_score": min(100, risk_score),
            "severity": _severity_from_score(min(100, risk_score)),
            "issues": issues,
            "non_destructive_probe": True,
            "error": str(exc),
        }
    except requests.RequestException as exc:
        logger.warning("Scan request failed for %s %s: %s", probe_method, target_url, exc)
        return {
            "path": path,
            "method": upper_method,
            "documented": is_documented,
            "status_code": None,
            "risk_score": min(100, risk_score),
            "severity": _severity_from_score(min(100, risk_score)),
            "issues": issues,
            "non_destructive_probe": True,
            "error": "Target request failed or timed out",
        }

    if headers.get("access-control-allow-origin", "").strip() == "*":
        issues.append("API8: Overly permissive CORS header (Access-Control-Allow-Origin: *)")
        risk_score += 20

    if probe_method == "GET" and 200 <= status_code < 300:
        issues.append("API2: Endpoint returned 2xx without authentication headers")
        risk_score += 25

    body_text = body[:16384].decode("utf-8", errors="ignore")
    if status_code >= 500 or any(p.search(body_text) for p in _TRACEBACK_PATTERNS):
        issues.append("API8: Server error or potential stack trace / internal detail exposure")
        risk_score += 25

    lower_path = path.lower()
    if status_code < 404 and any(keyword in lower_path for keyword in _SENSITIVE_PATH_KEYWORDS):
        issues.append("API9: Potentially sensitive administrative or debug path is reachable")
        risk_score += 10

    if "x-content-type-options" not in headers:
        issues.append("API8: Missing X-Content-Type-Options: nosniff header")
        risk_score += 5

    if parts.scheme.lower() == "https" and "strict-transport-security" not in headers:
        issues.append("API8: Missing Strict-Transport-Security header on HTTPS endpoint")
        risk_score += 5

    has_rate_limit_header = any(
        h in headers
        for h in ("x-ratelimit-limit", "ratelimit-limit", "retry-after")
    )
    if not has_rate_limit_header:
        issues.append("API4: No rate-limiting headers detected in response")
        risk_score += 5

    capped_score = min(100, risk_score)
    return {
        "path": path,
        "method": upper_method,
        "documented": is_documented,
        "status_code": status_code,
        "risk_score": capped_score,
        "severity": _severity_from_score(capped_score),
        "issues": issues,
        "non_destructive_probe": True,
        "error": None,
    }
