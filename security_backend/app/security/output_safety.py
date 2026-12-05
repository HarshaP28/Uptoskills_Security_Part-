"""AI response safety, secret leak prevention, PII redaction, and safe URL filtering."""
from __future__ import annotations

import re

import bleach

from app.core.logging import redact_sensitive_text
from app.core.metrics import OUTPUT_REDACTIONS_TOTAL
from app.security.input_guard import validate_safe_external_url

_INTERNAL_PATH_RE = re.compile(r"(?:[A-Za-z]:\\(?:Users|Windows|Program Files|app)[^\s\"']+)|(?:/etc/(?:passwd|shadow|hosts)|/app/\.env)", re.I)
_URL_RE = re.compile(r"https?://[^\s)\]>\"']+", re.I)
_HARMFUL_OUTPUT_RE = re.compile(r"(<\s*script\b|javascript:|onerror\s*=|onload\s*=)", re.I)

_OFFICIAL_PUBLIC_EMAILS = {"info@uptoskills.com"}


def filter_ai_response(answer_text: str) -> tuple[str, list[str]]:
    """
    Deterministic output safety filter:
    - Strips HTML/script XSS
    - Redacts any leaked secrets, JWTs, API keys, or non-official PII
    - Redacts leaked server filesystem paths
    - Blocks or strips external non-allowlisted phishing URLs
    Returns (safe_text, list_of_redaction_reasons).
    """
    reasons: list[str] = []
    text = answer_text or ""

    if _HARMFUL_OUTPUT_RE.search(text):
        reasons.append("xss_stripped")
        OUTPUT_REDACTIONS_TOTAL.labels(kind="xss").inc()
    text = bleach.clean(text, tags=[], attributes={}, strip=True)

    # Preserve official public UptoSkills contact email if present
    placeholder = "__UPTOSKILLS_PUBLIC_EMAIL__"
    text_for_pii = text.replace("info@uptoskills.com", placeholder)
    redacted = redact_sensitive_text(text_for_pii)
    if redacted != text_for_pii:
        reasons.append("sensitive_data_redacted")
        OUTPUT_REDACTIONS_TOTAL.labels(kind="pii_or_secret").inc()
    text = redacted.replace(placeholder, "info@uptoskills.com")

    if _INTERNAL_PATH_RE.search(text):
        text = _INTERNAL_PATH_RE.sub("[REDACTED_PATH]", text)
        reasons.append("internal_path_redacted")
        OUTPUT_REDACTIONS_TOTAL.labels(kind="internal_path").inc()

    for url in _URL_RE.findall(text):
        clean_u = url.rstrip(".,;:)")
        ok, _ = validate_safe_external_url(clean_u, resolve_dns=False)
        if not ok:
            text = text.replace(clean_u, "[UNVERIFIED_LINK_REMOVED]")
            reasons.append("unverified_url_removed")
            OUTPUT_REDACTIONS_TOTAL.labels(kind="unsafe_url").inc()

    return text.strip(), reasons
