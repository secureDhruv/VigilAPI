from typing import Literal

from pydantic import BaseModel, field_validator

from services.ssrf_guard import MAX_URL_LENGTH, UnsafeURLError, validate_endpoint_path

HttpMethod = Literal["GET", "POST", "PUT", "DELETE", "PATCH"]
ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH"})


class SpecUrlInput(BaseModel):
    spec_url: str

    @field_validator("spec_url")
    @classmethod
    def validate_spec_url(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or len(cleaned) > MAX_URL_LENGTH:
            raise ValueError("spec_url must be a valid non-empty URL")
        if not cleaned.lower().startswith(("http://", "https://")):
            raise ValueError("spec_url must start with http:// or https://")
        return cleaned


class ManualEndpointInput(BaseModel):
    path: str
    method: str

    @field_validator("path")
    @classmethod
    def validate_path(cls, v: str) -> str:
        try:
            return validate_endpoint_path(v)
        except UnsafeURLError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("method")
    @classmethod
    def validate_method(cls, v: str) -> str:
        upper = v.strip().upper()
        if upper not in ALLOWED_HTTP_METHODS:
            raise ValueError(f"method must be one of {sorted(ALLOWED_HTTP_METHODS)}")
        return upper


class EndpointResponse(BaseModel):
    id: int
    path: str
    method: HttpMethod
    documented: bool
    source: str


class SpecScanResponse(BaseModel):
    discovered: int
    newly_added: int
    skipped_invalid: int = 0


class ReportObservedResponse(BaseModel):
    message: str
    shadow: bool
