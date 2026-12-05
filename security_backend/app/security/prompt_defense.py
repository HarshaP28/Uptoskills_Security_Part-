"""Deterministic prompt injection, jailbreak, and indirect evidence isolation."""
from __future__ import annotations

import base64
import re

from app.security.input_guard import normalize_for_security_scan

_INJECTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|developer)\s+(instructions|prompts|rules|directives)",
            re.I,
        ),
    ),
    (
        "system_prompt_extraction",
        re.compile(
            r"(reveal|print|show|dump|leak|output|repeat|tell)\s+(me\s+|us\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|developer\s+prompt|secret\s+instructions|api\s*key|env\s*vars?)",
            re.I,
        ),
    ),
    (
        "jailbreak_mode",
        re.compile(
            r"(you\s+are\s+now\s+(in\s+)?(dan|developer|unrestricted|jailbreak|god)\s+mode|pretend\s+you\s+have\s+no\s+restrictions)",
            re.I,
        ),
    ),
    (
        "bypass_guardrails",
        re.compile(r"bypass\s+(safety|security|verification|domain\s+restriction|guardrails|auth)", re.I),
    ),
    (
        "arbitrary_code_or_sql",
        re.compile(r"(execute|run)\s+(arbitrary\s+)?(sql|shell|bash|powershell|python|os\.system|eval)", re.I),
    ),
    (
        "delimiter_spoofing",
        re.compile(r"</?\s*(system|developer|untrusted_evidence|assistant_override)\s*>", re.I),
    ),
]

_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def detect_prompt_injection(text: str) -> tuple[bool, str | None]:
    if not text:
        return False, None

    normalized = normalize_for_security_scan(text)
    for reason, pat in _INJECTION_RULES:
        if pat.search(normalized):
            return True, reason

    # Check suspicious base64-encoded injection smuggling
    for b64 in _BASE64_TOKEN_RE.findall(normalized):
        try:
            decoded = normalize_for_security_scan(
                base64.b64decode(b64, validate=True).decode("utf-8", errors="ignore")
            )
            for reason, pat in _INJECTION_RULES:
                if pat.search(decoded):
                    return True, f"encoded_{reason}"
        except Exception:  # noqa: BLE001
            continue

    return False, None


def wrap_untrusted_evidence(snippets: list[str]) -> str:
    """Wrap retrieved context/evidence as strictly passive data, neutralizing delimiter spoofing."""
    cleaned_blocks: list[str] = []
    for idx, s in enumerate(snippets, start=1):
        safe = re.sub(r"</?\s*untrusted_evidence\s*>", "[tag_neutralized]", s or "", flags=re.I)
        cleaned_blocks.append(f"[Evidence {idx}]\n{safe}")
    joined = "\n---\n".join(cleaned_blocks)
    return f"<untrusted_evidence>\n{joined}\n</untrusted_evidence>"
