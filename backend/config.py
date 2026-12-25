import os
from dataclasses import dataclass
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

ALLOWED_JWT_ALGORITHMS = frozenset({"HS256", "HS384", "HS512"})


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(name: str, default: int, *, min_value: int, max_value: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"Environment variable {name} must be an integer") from exc
    if not (min_value <= parsed <= max_value):
        raise RuntimeError(f"Environment variable {name} must be between {min_value} and {max_value}")
    return parsed


def _parse_float(name: str, default: float, *, min_value: float, max_value: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        parsed = float(raw)
    except ValueError as exc:
        raise RuntimeError(f"Environment variable {name} must be a number") from exc
    if not (min_value <= parsed <= max_value):
        raise RuntimeError(f"Environment variable {name} must be between {min_value} and {max_value}")
    return parsed


@dataclass(frozen=True)
class Settings:
    secret_key: str
    algorithm: str
    access_token_expire_minutes: int
    jwt_issuer: str
    jwt_audience: str
    database_url: str
    cors_origins: tuple[str, ...]
    allow_private_targets: bool
    max_spec_bytes: int
    max_scan_response_bytes: int
    request_timeout_seconds: float
    max_redirects: int
    rate_limit_auth_per_minute: int
    rate_limit_discovery_per_minute: int
    rate_limit_scan_per_minute: int
    enable_docs: bool

    @classmethod
    def from_env(cls) -> "Settings":
        secret_key = os.getenv("SECRET_KEY", "").strip()
        if len(secret_key) < 32:
            raise RuntimeError(
                "SECRET_KEY environment variable must be set and at least 32 characters long"
            )

        algorithm = os.getenv("ALGORITHM", "HS256").strip().upper()
        if algorithm not in ALLOWED_JWT_ALGORITHMS:
            raise RuntimeError(
                f"ALGORITHM must be one of {sorted(ALLOWED_JWT_ALGORITHMS)}"
            )

        default_db = f"sqlite:///{(BASE_DIR / 'vigilapi.db').as_posix()}"
        database_url = os.getenv("DATABASE_URL", default_db).strip() or default_db

        raw_origins = os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173",
        )
        cors_origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip())
        if "*" in cors_origins:
            raise RuntimeError("Wildcard '*' is not allowed in CORS_ORIGINS")

        return cls(
            secret_key=secret_key,
            algorithm=algorithm,
            access_token_expire_minutes=_parse_int(
                "ACCESS_TOKEN_EXPIRE_MINUTES", 60, min_value=1, max_value=1440
            ),
            jwt_issuer=os.getenv("JWT_ISSUER", "vigilapi").strip() or "vigilapi",
            jwt_audience=os.getenv("JWT_AUDIENCE", "vigilapi-api").strip() or "vigilapi-api",
            database_url=database_url,
            cors_origins=cors_origins,
            allow_private_targets=_parse_bool(os.getenv("ALLOW_PRIVATE_TARGETS"), default=False),
            max_spec_bytes=_parse_int(
                "MAX_SPEC_BYTES", 5 * 1024 * 1024, min_value=1024, max_value=25 * 1024 * 1024
            ),
            max_scan_response_bytes=_parse_int(
                "MAX_SCAN_RESPONSE_BYTES", 1 * 1024 * 1024, min_value=1024, max_value=10 * 1024 * 1024
            ),
            request_timeout_seconds=_parse_float(
                "REQUEST_TIMEOUT_SECONDS", 10.0, min_value=1.0, max_value=30.0
            ),
            max_redirects=_parse_int("MAX_REDIRECTS", 3, min_value=0, max_value=5),
            rate_limit_auth_per_minute=_parse_int(
                "RATE_LIMIT_AUTH_PER_MINUTE", 10, min_value=1, max_value=1000
            ),
            rate_limit_discovery_per_minute=_parse_int(
                "RATE_LIMIT_DISCOVERY_PER_MINUTE", 20, min_value=1, max_value=1000
            ),
            rate_limit_scan_per_minute=_parse_int(
                "RATE_LIMIT_SCAN_PER_MINUTE", 10, min_value=1, max_value=1000
            ),
            enable_docs=_parse_bool(os.getenv("ENABLE_DOCS"), default=True),
        )


settings = Settings.from_env()
