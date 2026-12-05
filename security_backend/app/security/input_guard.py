"""Input validation, XSS sanitization, SQL-injection detection, and SSRF protection."""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

import bleach

from app.core.config import get_settings

_SQLI_PATTERNS = [
    re.compile(r"\bunion\s+(all\s+)?select\b", re.I),
    re.compile(r";\s*(drop|delete|truncate|alter|insert|update)\s+(table|from|into)\b", re.I),
    re.compile(r"('\s*or\s*'?\d+'?\s*=\s*'?\d+|\b1\s*=\s*1\b\s*--)", re.I),
    re.compile(r"\b(xp_cmdshell|information_schema|pg_sleep|sleep\s*\()\b", re.I),
]

_XSS_PATTERNS = [
    re.compile(r"<\s*script\b|</\s*script\s*>", re.I),
    re.compile(r"\bjavascript\s*:|\bvbscript\s*:|\bdata\s*:text/html", re.I),
    re.compile(r"\bon(error|load|click|mouseover|focus)\s*=", re.I),
]


def sanitize_user_text(raw: str, max_len: int | None = None) -> str:
    settings = get_settings()
    limit = max_len or settings.max_message_chars
    # Remove null bytes and ASCII control characters except newline/tab
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw or "")
    cleaned = bleach.clean(cleaned, tags=[], attributes={}, strip=True)
    return cleaned.strip()[:limit]


def detect_sqli_or_xss(text: str) -> tuple[bool, str | None]:
    if not text:
        return False, None
    for pat in _XSS_PATTERNS:
        if pat.search(text):
            return True, "xss_payload_detected"
    for pat in _SQLI_PATTERNS:
        if pat.search(text):
            return True, "sql_injection_payload_detected"
    return False, None


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_safe_external_url(url: str, resolve_dns: bool = True) -> tuple[bool, str]:
    settings = get_settings()
    parsed = urlparse((url or "").strip())
    if parsed.scheme != "https":
        return False, f"Disallowed scheme: {parsed.scheme}"
    if not parsed.hostname:
        return False, "Missing hostname"
    if parsed.username or parsed.password:
        return False, "Credentials in URL forbidden"

    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1", "169.254.169.254", "metadata.google.internal"}:
        return False, f"Blocked internal host: {host}"

    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_non_public_ip(ip_obj):
            return False, f"Blocked non-public IP: {host}"
    except ValueError:
        pass

    allowlist = settings.allowlisted_domains_set
    if not any(host == d or host.endswith(f".{d}") for d in allowlist):
        return False, f"Host '{host}' not in allowlist"

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
            for info in infos:
                ip_obj = ipaddress.ip_address(info[4][0])
                if _is_non_public_ip(ip_obj):
                    return False, f"Resolved IP {info[4][0]} is non-public"
        except socket.gaierror as exc:
            return False, f"DNS resolution failed: {exc}"

    return True, "ok"
