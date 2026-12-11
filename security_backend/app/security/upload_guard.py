"""Secure document upload validation: extension, MIME, magic bytes, size, path traversal & injection scan."""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass

# pyrefly: ignore[missing-import]
import pymupdf

from app.core.config import get_settings
from app.security.input_guard import sanitize_user_text
from app.security.prompt_defense import detect_prompt_injection

_ALLOWED_EXTENSIONS = {".pdf", ".txt", ".md"}
_ALLOWED_CONTENT_TYPES = {
    ".pdf": {"application/pdf"},
    ".txt": {"text/plain", "application/octet-stream"},
    ".md": {"text/markdown", "text/plain", "application/octet-stream"},
}
_PDF_ACTIVE_EXPLOIT_MARKERS = re.compile(rb"(/JavaScript|/JS|/Launch|/OpenAction|/AA\b)", re.I)
MAX_PDF_PAGES = 50


@dataclass
class ValidatedUpload:
    safe_filename: str
    sha256_digest: str
    extracted_text: str
    byte_size: int


def validate_and_extract_upload(
    *,
    filename: str,
    content_type: str | None,
    raw_bytes: bytes,
) -> ValidatedUpload:
    settings = get_settings()

    # Reject path traversal and normalize filename
    base = os.path.basename(filename or "").strip()
    if not base or ".." in (filename or "") or "/" in (filename or "") or "\\" in (filename or ""):
        raise ValueError("Invalid filename or path traversal detected")

    _, ext = os.path.splitext(base.lower())
    if ext not in _ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file type '{ext}'. Allowed: .pdf, .txt, .md")

    if content_type and content_type.lower() not in _ALLOWED_CONTENT_TYPES[ext]:
        raise ValueError(f"MIME type '{content_type}' does not match extension '{ext}'")

    if len(raw_bytes) == 0:
        raise ValueError("Uploaded file is empty")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise ValueError(f"File exceeds max allowed size ({settings.max_upload_bytes} bytes)")

    digest = hashlib.sha256(raw_bytes).hexdigest()

    if ext == ".pdf":
        if not raw_bytes.startswith(b"%PDF-"):
            raise ValueError("Invalid PDF signature (missing %PDF- magic header)")
        if _PDF_ACTIVE_EXPLOIT_MARKERS.search(raw_bytes):
            raise ValueError("PDF rejected: active script/launch actions (/JavaScript, /Launch, /OpenAction) are forbidden")
        doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
        try:
            if doc.page_count > MAX_PDF_PAGES:
                raise ValueError(f"PDF exceeds maximum allowed page count ({MAX_PDF_PAGES})")
            pages = [page.get_text("text") for page in doc]
        finally:
            doc.close()
        raw_text = "\n\n".join(pages)
    else:
        raw_text = raw_bytes.decode("utf-8", errors="strict")

    sanitized = sanitize_user_text(raw_text, max_len=100_000)
    if len(sanitized) < 10:
        raise ValueError("Extracted document text is empty or too short")

    inj, reason = detect_prompt_injection(sanitized)
    if inj:
        raise ValueError(f"Document rejected due to embedded prompt-injection pattern: {reason}")

    return ValidatedUpload(
        safe_filename=re.sub(r"[^A-Za-z0-9._-]", "_", base)[:120],
        sha256_digest=digest,
        extracted_text=sanitized,
        byte_size=len(raw_bytes),
    )
