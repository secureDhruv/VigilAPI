import ipaddress
import re
import socket
from urllib.parse import urljoin, urlsplit

import requests

ALLOWED_SCHEMES = frozenset({"http", "https"})
MAX_URL_LENGTH = 2048
MAX_PATH_LENGTH = 1024
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

# Always block cloud instance metadata endpoints even if ALLOW_PRIVATE_TARGETS=true
ALWAYS_BLOCKED_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class UnsafeURLError(ValueError):
    """Raised when a URL or endpoint path fails SSRF or safety validation."""


class ResponseTooLargeError(UnsafeURLError):
    """Raised when a remote HTTP response exceeds the allowed byte limit."""


def _is_blocked_ip(ip_str: str, *, allow_private: bool) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip in ALWAYS_BLOCKED_IPS or ip.is_multicast or ip.is_unspecified:
        return True

    if allow_private:
        return False

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
    )


def validate_endpoint_path(path: str) -> str:
    """Validate an API endpoint path to prevent path traversal and URL confusion."""
    if not isinstance(path, str):
        raise UnsafeURLError("Path must be a string")

    cleaned = path.strip()
    if not cleaned:
        raise UnsafeURLError("Path cannot be empty")
    if len(cleaned) > MAX_PATH_LENGTH:
        raise UnsafeURLError(f"Path exceeds maximum length of {MAX_PATH_LENGTH}")
    if _CONTROL_CHAR_RE.search(cleaned) or any(ch.isspace() for ch in cleaned):
        raise UnsafeURLError("Path must not contain whitespace or control characters")
    if not cleaned.startswith("/"):
        raise UnsafeURLError("Path must start with '/'")
    if cleaned.startswith("//"):
        raise UnsafeURLError("Path must not start with '//'")
    if "\\" in cleaned or "@" in cleaned or "://" in cleaned:
        raise UnsafeURLError("Path contains disallowed URL characters")

    segments = cleaned.split("?", 1)[0].split("#", 1)[0].split("/")
    if any(seg == ".." for seg in segments):
        raise UnsafeURLError("Path traversal segments ('..') are not allowed")

    return cleaned


def build_target_url(base_url: str, path: str) -> str:
    """Safely join a base URL and validated endpoint path without changing origin."""
    base = base_url.strip().rstrip("/")
    validated_path = validate_endpoint_path(path)
    base_parts = urlsplit(base)
    if base_parts.scheme.lower() not in ALLOWED_SCHEMES or not base_parts.hostname:
        raise UnsafeURLError("Base URL must be a valid http:// or https:// URL")

    joined = f"{base}{validated_path}"
    joined_parts = urlsplit(joined)
    if (
        joined_parts.scheme.lower() != base_parts.scheme.lower()
        or joined_parts.netloc.lower() != base_parts.netloc.lower()
    ):
        raise UnsafeURLError("Constructed URL does not match target origin")
    return joined


def validate_and_resolve_url(url: str, *, allow_private: bool = False) -> tuple[str, list[str]]:
    """Validate URL syntax/scheme and ensure resolved IPs pass SSRF checks.

    Note: For complete DNS-rebinding immunity in high-security deployments,
    route outbound scanner traffic through a dedicated egress proxy that
    enforces the same IP policy on the actual connected socket.
    """
    if not isinstance(url, str):
        raise UnsafeURLError("URL must be a string")

    cleaned = url.strip()
    if not cleaned:
        raise UnsafeURLError("URL cannot be empty")
    if len(cleaned) > MAX_URL_LENGTH:
        raise UnsafeURLError(f"URL exceeds maximum length of {MAX_URL_LENGTH}")
    if _CONTROL_CHAR_RE.search(cleaned):
        raise UnsafeURLError("URL must not contain control characters")

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http:// and https:// URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise UnsafeURLError("Embedded credentials in URLs are not allowed")
    if not parts.hostname:
        raise UnsafeURLError("URL must include a valid hostname")

    try:
        port = parts.port
    except ValueError as exc:
        raise UnsafeURLError("URL contains an invalid port") from exc

    if port is not None and not (1 <= port <= 65535):
        raise UnsafeURLError("URL port must be between 1 and 65535")

    lookup_port = port if port is not None else (443 if scheme == "https" else 80)

    try:
        addr_info = socket.getaddrinfo(
            parts.hostname, lookup_port, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise UnsafeURLError(f"Could not resolve hostname: {parts.hostname}") from exc

    if not addr_info:
        raise UnsafeURLError(f"No IP addresses resolved for hostname: {parts.hostname}")

    resolved_ips: list[str] = []
    for entry in addr_info:
        ip_str = entry[4][0]
        if _is_blocked_ip(ip_str, allow_private=allow_private):
            raise UnsafeURLError(
                f"Target IP address {ip_str} is blocked by SSRF policy"
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    return cleaned, resolved_ips


def safe_fetch(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 10.0,
    max_bytes: int = 5 * 1024 * 1024,
    max_redirects: int = 3,
    allow_private: bool = False,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes, str]:
    """Perform an SSRF-validated HTTP request with bounded redirects and size."""
    current_url = url
    req_headers = {"User-Agent": "VigilAPI-Scanner/1.0"}
    if headers:
        req_headers.update(headers)

    session = requests.Session()
    try:
        for _ in range(max_redirects + 1):
            validated_url, _ = validate_and_resolve_url(
                current_url, allow_private=allow_private
            )
            with session.request(
                method=method,
                url=validated_url,
                headers=req_headers,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
            ) as response:
                if response.status_code in REDIRECT_STATUS_CODES:
                    location = response.headers.get("Location")
                    if not location:
                        raise UnsafeURLError("Redirect response missing Location header")
                    current_url = urljoin(validated_url, location)
                    continue

                content_length = response.headers.get("Content-Length")
                if content_length:
                    try:
                        if int(content_length) > max_bytes:
                            raise ResponseTooLargeError(
                                f"Response exceeds maximum allowed size of {max_bytes} bytes"
                            )
                    except ValueError:
                        pass

                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_content(chunk_size=16384):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise ResponseTooLargeError(
                            f"Response exceeds maximum allowed size of {max_bytes} bytes"
                        )
                    chunks.append(chunk)

                lower_headers = {k.lower(): v for k, v in response.headers.items()}
                return response.status_code, lower_headers, b"".join(chunks), validated_url

        raise UnsafeURLError(f"Too many redirects (exceeded {max_redirects})")
    finally:
        session.close()
