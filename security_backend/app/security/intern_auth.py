"""
Strict Email Username & Intern Code Authentication Module.
- Accepts ONLY valid email addresses as username (no plain usernames or non-email inputs)
- Accepts ONLY matching Intern Codes following pattern e.g. `USINT2026150933842` (^USINT\\d{13}$)
- Verifies BOTH that the email exists AND that the intern code exists & matches that exact email
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.logging import log_security_audit_event
from app.core.metrics import AUTH_FAILURES_TOTAL
from app.db.models import InternAccount, SecurityEvent
from app.security.auth import hash_value, normalize_role
from app.security.input_guard import detect_sqli_or_xss
from app.security.password_policy import hash_password, verify_password

_EMAIL_STRICT_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


@dataclass
class VerifiedInternLogin:
    account_id: str
    email: str
    role: str


def validate_email_username(raw_username: str) -> tuple[bool, str, str]:
    """Ensure username is strictly a valid email address with no whitespace or injection payloads."""
    val = (raw_username or "")
    if val != val.strip() or not val or len(val) > 254:
        return False, "", "Username must be a valid non-empty email address without surrounding spaces."
    bad, _ = detect_sqli_or_xss(val)
    if bad:
        return False, "", "Invalid email characters detected."
    normalized = val.lower()
    if not _EMAIL_STRICT_RE.match(normalized) or ".." in normalized:
        return False, "", "Username must strictly be a valid email address (e.g. user@uptoskills.com)."
    return True, normalized, "ok"


def validate_intern_code_format(raw_password: str) -> tuple[bool, str, str]:
    """Ensure password is strictly a valid Intern Code matching configured pattern (e.g. USINT2026150933842)."""
    val = (raw_password or "")
    if val != val.strip() or not val:
        return False, "", "Password must be a valid Intern Code without surrounding whitespace."
    bad, _ = detect_sqli_or_xss(val)
    if bad:
        return False, "", "Invalid Intern Code characters detected."
    pattern = re.compile(get_settings().intern_code_regex)
    if not pattern.match(val):
        return (
            False,
            "",
            "Password must strictly match the Intern Code format (e.g. USINT2026150933842).",
        )
    return True, val, "ok"


async def register_intern_account(
    db: AsyncSession,
    *,
    email: str,
    intern_code: str,
    role: str = "intern",
) -> tuple[bool, str, InternAccount | None]:
    """Register or update an existing intern account after validating strict email + intern code."""
    ok_em, clean_email, err_em = validate_email_username(email)
    if not ok_em:
        return False, err_em, None
    ok_ic, clean_code, err_ic = validate_intern_code_format(intern_code)
    if not ok_ic:
        return False, err_ic, None

    code_digest = hash_value(f"intern_code:{clean_code}")
    code_hash = hash_password(clean_code)
    norm_role = normalize_role(role)

    # Ensure same intern code cannot belong to a different email
    owner_by_code = (
        await db.execute(select(InternAccount).where(InternAccount.intern_code_digest == code_digest))
    ).scalar_one_or_none()
    if owner_by_code and owner_by_code.email != clean_email:
        return False, "Intern code is already assigned to another email account.", None

    existing = (
        await db.execute(select(InternAccount).where(InternAccount.email == clean_email))
    ).scalar_one_or_none()
    if existing:
        existing.intern_code_digest = code_digest
        existing.intern_code_hash = code_hash
        existing.role = norm_role
        existing.is_active = True
        await db.commit()
        await db.refresh(existing)
        return True, "Intern account updated.", existing

    acct = InternAccount(
        email=clean_email,
        intern_code_digest=code_digest,
        intern_code_hash=code_hash,
        role=norm_role,
        is_active=True,
    )
    db.add(acct)
    await db.commit()
    await db.refresh(acct)
    return True, "Intern account registered.", acct


async def authenticate_email_and_intern_code(
    db: AsyncSession,
    *,
    username: str,
    password: str,
    ip_hash: str,
) -> tuple[VerifiedInternLogin | None, str]:
    """
    Authenticate ONLY if:
    1) username is a valid email address AND exists as an active InternAccount
    2) password matches the Intern Code format AND exists in InternAccount AND matches that exact email
    """
    _, clean_email, err_em = validate_email_username(username)
    if err_em != "ok":
        return None, err_em

    _, clean_code, err_ic = validate_intern_code_format(password)
    if err_ic != "ok":
        return None, err_ic

    # Check both email existence and intern code existence
    acct = (
        await db.execute(
            select(InternAccount).where(
                InternAccount.email == clean_email,
                InternAccount.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()

    if acct is None:
        AUTH_FAILURES_TOTAL.labels(reason="email_not_found").inc()
        db.add(
            SecurityEvent(
                actor_user_id=f"email:{hash_value(clean_email)[:16]}",
                layer="intern_auth",
                event_type="login_rejected_email_not_found",
                severity="medium",
                ip_hash=ip_hash,
            )
        )
        await db.commit()
        log_security_audit_event(
            layer="intern_auth",
            event_type="login_rejected_email_not_found",
            status_code=401,
            actor_id=clean_email,
            ip_hash=ip_hash,
            path="/api/ai/auth/login",
            method="POST",
        )
        return None, "Email does not exist or is inactive."

    code_digest = hash_value(f"intern_code:{clean_code}")
    code_exists = (
        await db.execute(
            select(InternAccount.id).where(
                InternAccount.intern_code_digest == code_digest,
                InternAccount.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()

    if code_exists is None or acct.intern_code_digest != code_digest or not verify_password(clean_code, acct.intern_code_hash):
        AUTH_FAILURES_TOTAL.labels(reason="invalid_intern_code").inc()
        db.add(
            SecurityEvent(
                actor_user_id=str(acct.id),
                layer="intern_auth",
                event_type="login_rejected_invalid_intern_code",
                severity="high",
                ip_hash=ip_hash,
            )
        )
        await db.commit()
        log_security_audit_event(
            layer="intern_auth",
            event_type="login_rejected_invalid_intern_code",
            status_code=401,
            actor_id=str(acct.id),
            ip_hash=ip_hash,
            path="/api/ai/auth/login",
            method="POST",
        )
        return None, "Intern code does not exist or does not match this email."

    db.add(
        SecurityEvent(
            actor_user_id=str(acct.id),
            layer="intern_auth",
            event_type="intern_login_success",
            severity="info",
            ip_hash=ip_hash,
        )
    )
    await db.commit()
    return VerifiedInternLogin(account_id=str(acct.id), email=acct.email, role=acct.role), "ok"
