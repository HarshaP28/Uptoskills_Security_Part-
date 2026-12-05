"""
Third-Party AI Data Minimization (SR-27):
Scrubs PII, secrets, government/tax IDs, and internal identifiers BEFORE sending any
prompt or RAG context to third-party AI providers (Gemini / OpenAI / Groq / OpenRouter).
"""
from __future__ import annotations

import re

from app.core.logging import redact_sensitive_text

_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_AADHAAR_RE = re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")


def minimize_outbound_text(text: str, max_len: int = 1800) -> tuple[str, bool]:
    """Strip PII, secrets, and long IDs before outbound third-party LLM transmission."""
    if not text:
        return "", False
    # Preserve official public support contact if present
    marker = "__OFFICIAL_UPTOSKILLS_EMAIL__"
    work = text.replace("info@uptoskills.com", marker)
    scrubbed = redact_sensitive_text(work)
    scrubbed = _PAN_RE.sub("[REDACTED_ID]", scrubbed)
    scrubbed = _AADHAAR_RE.sub("[REDACTED_AADHAAR]", scrubbed)
    scrubbed = _CARD_RE.sub("[REDACTED_CARD]", scrubbed)
    scrubbed = scrubbed.replace(marker, "info@uptoskills.com")
    changed = scrubbed != text
    return scrubbed[:max_len], changed


def minimize_outbound_llm_payload(
    *,
    user_query: str,
    evidence_texts: list[str],
) -> tuple[str, list[str], bool]:
    clean_query, q_changed = minimize_outbound_text(user_query, max_len=1500)
    clean_evidence: list[str] = []
    any_changed = q_changed
    for ev in evidence_texts[:4]:
        ce, c_changed = minimize_outbound_text(ev, max_len=900)
        if ce:
            clean_evidence.append(ce)
        any_changed = any_changed or c_changed
    return clean_query, clean_evidence, any_changed
