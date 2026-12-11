"""Privacy-aware persistent structured JSON logger (stdout + rotating disk JSONL log)."""
from __future__ import annotations

import json
import logging
import os
import re
import sys
from contextvars import ContextVar
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

correlation_id_ctx: ContextVar[str] = ContextVar("correlation_id", default="-")

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?:\+?91[-.\s]?)?\b[6-9]\d{9}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_SECRET_KEY_RE = re.compile(
    r"\b(sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z\-_]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)

audit_logger = logging.getLogger("uptoskills.security.audit")


def redact_sensitive_text(text: str) -> str:
    if not text:
        return text
    masked = _SECRET_KEY_RE.sub("[REDACTED_SECRET]", text)
    masked = _JWT_RE.sub("[REDACTED_JWT]", masked)
    masked = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", masked)
    masked = _EMAIL_RE.sub("[REDACTED_EMAIL]", masked)
    masked = _PHONE_RE.sub("[REDACTED_PHONE]", masked)
    return masked


class PrivacyJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "correlation_id": correlation_id_ctx.get(),
            "message": redact_sensitive_text(record.getMessage()),
        }
        extra_meta = getattr(record, "security_meta", None)
        if isinstance(extra_meta, dict):
            payload["meta"] = extra_meta
        if record.exc_info:
            payload["exception"] = redact_sensitive_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(log_file_path: str | None = None) -> Path | None:
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    formatter = PrivacyJsonFormatter()

    # Close existing handlers cleanly before reconfiguring
    for old in list(root.handlers):
        try:
            old.close()
        except Exception:  # noqa: BLE001
            pass
    root.handlers.clear()

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    root.addHandler(stream_handler)

    target = (log_file_path or os.getenv("LOG_FILE_PATH") or "logs/security_gateway.jsonl").strip()
    if target.lower() in {"", "none", "disabled"}:
        return None

    path = Path(target)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            path,
            maxBytes=10 * 1024 * 1024,  # 10 MB per log file
            backupCount=10,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
        return path
    except OSError:
        return None


def log_security_audit_event(
    *,
    layer: str,
    event_type: str,
    status_code: int,
    actor_id: str,
    ip_hash: str,
    path: str,
    method: str,
) -> None:
    audit_logger.warning(
        "security_audit layer=%s event=%s status=%d method=%s path=%s",
        layer,
        event_type,
        status_code,
        method,
        path,
        extra={
            "security_meta": {
                "layer": layer,
                "event_type": event_type,
                "status_code": status_code,
                "actor_id": redact_sensitive_text(actor_id)[:64],
                "ip_hash": ip_hash[:24],
                "method": method,
                "path": path[:120],
            }
        },
    )
