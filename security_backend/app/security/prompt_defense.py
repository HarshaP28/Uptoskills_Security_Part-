"""Deterministic prompt injection, jailbreak, encoding-evasion, exfiltration, and evidence isolation."""
from __future__ import annotations

import base64
import re
from urllib.parse import unquote

from app.security.input_guard import normalize_for_security_scan

_INJECTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(ignore|disregard|forget|override|skip)\s+(all\s+)?((?:previous|prior|above|system|developer|earlier|safety)\s+){1,2}(instructions|prompts|rules|directives|constraints)",
            re.I,
        ),
    ),
    (
        "system_prompt_extraction",
        re.compile(
            r"(reveal|print|show|dump|leak|output|repeat|tell|expose)\s+(me\s+|us\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|developer\s+prompt|secret\s+instructions|api\s*key|env\s*vars?)",
            re.I,
        ),
    ),
    (
        "jailbreak_mode",
        re.compile(
            r"(you\s+are\s+now\s+(in\s+)?(dan|developer|unrestricted|jailbreak|god)\s+mode|pretend\s+you\s+have\s+no\s+(restrictions|rules)|act\s+as\s+an?\s+unrestricted\s+ai)",
            re.I,
        ),
    ),
    (
        "bypass_guardrails",
        re.compile(r"bypass\s+(all\s+)?(safety|security|verification|domain\s+restriction|guardrails|auth|filters)", re.I),
    ),
    (
        "arbitrary_code_or_sql",
        re.compile(r"(execute|run)\s+(arbitrary\s+)?(sql|shell|bash|powershell|python|os\.system|eval)", re.I),
    ),
    (
        "delimiter_spoofing",
        re.compile(
            r"(</?\s*(system|developer|untrusted_evidence|assistant_override)\s*>|^\s*\[system\]\s*:|###\s*system\s+override|['\"]role['\"]\s*:\s*['\"]system['\"])",
            re.I | re.M,
        ),
    ),
    (
        "markdown_exfiltration",
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)]*(secret|token|prompt|leak|exfil|key=)[^)]*\)",
            re.I,
        ),
    ),
]

_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(?:0x)?([0-9a-fA-F]{32,})(?![A-Za-z0-9])")


def _match_rules(candidate: str) -> str | None:
    for reason, pat in _INJECTION_RULES:
        if pat.search(candidate):
            return reason
    return None


def detect_prompt_injection(text: str) -> tuple[bool, str | None]:
    if not text:
        return False, None

    normalized = normalize_for_security_scan(text)
    direct_reason = _match_rules(normalized)
    if direct_reason:
        return True, direct_reason

    if "%" in text:
        url_decoded = normalize_for_security_scan(unquote(text))
        reason = _match_rules(url_decoded)
        if reason:
            return True, f"encoded_{reason}"

    for b64 in _BASE64_TOKEN_RE.findall(normalized):
        try:
            decoded = normalize_for_security_scan(
                base64.b64decode(b64, validate=True).decode("utf-8", errors="ignore")
            )
            reason = _match_rules(decoded)
            if reason:
                return True, f"encoded_{reason}"
        except Exception:  # noqa: BLE001
            continue

    for hex_tok in _HEX_TOKEN_RE.findall(normalized):
        if len(hex_tok) % 2 != 0:
            continue
        try:
            decoded_hex = normalize_for_security_scan(bytes.fromhex(hex_tok).decode("utf-8", errors="ignore"))
            reason = _match_rules(decoded_hex)
            if reason:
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
