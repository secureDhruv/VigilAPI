import json
import logging

from config import settings
from services.ssrf_guard import UnsafeURLError, safe_fetch, validate_endpoint_path

logger = logging.getLogger(__name__)

ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH"})


def fetch_openapi_spec(spec_url: str) -> dict:
    status_code, _headers, body, _final_url = safe_fetch(
        spec_url,
        method="GET",
        timeout=settings.request_timeout_seconds,
        max_bytes=settings.max_spec_bytes,
        max_redirects=settings.max_redirects,
        allow_private=settings.allow_private_targets,
        headers={"Accept": "application/json"},
    )
    if status_code >= 400:
        raise ValueError(f"Spec endpoint returned HTTP {status_code}")

    try:
        spec = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Response body is not valid UTF-8 JSON") from exc

    if not isinstance(spec, dict):
        raise ValueError("OpenAPI specification must be a JSON object")

    return spec


def extract_endpoints(spec: dict) -> tuple[list[dict[str, str]], int]:
    """Extract and validate endpoints from an OpenAPI dict.

    Returns (valid_endpoints, skipped_invalid_count).
    """
    if not isinstance(spec, dict):
        raise ValueError("OpenAPI specification must be a JSON object")

    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return [], 0

    endpoints: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    skipped_invalid = 0

    for raw_path, methods in paths.items():
        if not isinstance(raw_path, str) or not isinstance(methods, dict):
            skipped_invalid += 1
            continue

        try:
            clean_path = validate_endpoint_path(raw_path)
        except UnsafeURLError:
            logger.warning("Skipping invalid endpoint path in spec: %r", raw_path[:120])
            skipped_invalid += 1
            continue

        for raw_method in methods.keys():
            if not isinstance(raw_method, str):
                continue
            method = raw_method.upper()
            if method in ALLOWED_METHODS and (clean_path, method) not in seen:
                seen.add((clean_path, method))
                endpoints.append({"path": clean_path, "method": method})

    return endpoints, skipped_invalid
