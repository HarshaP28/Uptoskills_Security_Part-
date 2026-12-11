"""
Industry-Standard Password Policy & Secure Password Reset (NIST SP 800-63B / OWASP ASVS).
- 12–128 char range, complexity checks, min 6 unique chars, whitespace guard, sequential/repeat guards
- L33tspeak-normalized breached-password stem blocklist & current-password reuse prevention
- OWASP-grade PBKDF2-HMAC-SHA256 (600,000 iterations) with 16-byte CSPRNG salt
- Anti-enumeration single-use 15m password reset tokens (HMAC-SHA256 hashed at rest)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models import PasswordCredential, PasswordResetToken, SecurityEvent, UserSessionEpoch
from app.security.abuse_guard import abuse_store
from app.security.auth import auth_cache, hash_value

_PBKDF2_ITERATIONS = 600_000
_MIN_UNIQUE_CHARS = 6
_COMMON_BREACHED_PASSWORDS = frozenset(
    {
        "password",
        "password123",
        "password1234",
        "admin123456",
        "qwerty12345",
        "letmein12345",
        "welcome12345",
        "uptoskills",
        "uptoskills123",
        "uptoskills@123",
        "123456789012",
        "changeme1234",
        "iloveyou1234",
    }
)
_BREACHED_STEMS = (
    "password",
    "passw0rd",
    "qwerty",
    "letmein",
    "welcome",
    "admin123",
    "iloveyou",
    "changeme",
    "123456",
    "uptoskills123",
    "uptoskills@123",
    "uptoskills2025",
    "uptoskills2026",
)
_L33T_TRANS = str.maketrans({"@": "a", "0": "o", "1": "i", "3": "e", "$": "s", "!": "i"})
_SEQUENTIAL_RE = re.compile(r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|asdf|zxcv)", re.I)
_REPEATED_CHAR_RE = re.compile(r"(.)\1{3,}")


@dataclass
class PasswordValidationResult:
    valid: bool
    score: int
    violations: list[str]


def validate_password_policy(
    password: str,
    *,
    email_or_username: str | None = None,
) -> PasswordValidationResult:
    settings = get_settings()
    violations: list[str] = []

    if password != password.strip():
        violations.append("Password must not start or end with whitespace.")

    trimmed = password.strip()
    if not trimmed or len(trimmed) < settings.password_min_length:
        violations.append(f"Password must be at least {settings.password_min_length} characters long.")
    if len(password) > settings.password_max_length:
        violations.append(f"Password must not exceed {settings.password_max_length} characters.")

    has_upper = any(c.isupper() for c in trimmed)
    has_lower = any(c.islower() for c in trimmed)
    has_digit = any(c.isdigit() for c in trimmed)
    has_symbol = any(not c.isalnum() and not c.isspace() for c in trimmed)

    if not has_upper:
        violations.append("Include at least one uppercase letter.")
    if not has_lower:
        violations.append("Include at least one lowercase letter.")
    if not has_digit:
        violations.append("Include at least one numeric digit.")
    if not has_symbol:
        violations.append("Include at least one special character (e.g. !@#$%^&*).")

    if len(set(trimmed)) < _MIN_UNIQUE_CHARS:
        violations.append(f"Use at least {_MIN_UNIQUE_CHARS} distinct characters.")

    lower_pw = trimmed.lower()
    unleeted_pw = lower_pw.translate(_L33T_TRANS)
    if (
        lower_pw in _COMMON_BREACHED_PASSWORDS
        or unleeted_pw in _COMMON_BREACHED_PASSWORDS
        or any(stem in lower_pw or stem in unleeted_pw for stem in _BREACHED_STEMS)
    ):
        violations.append("Password matches a commonly breached or predictable password.")

    if _REPEATED_CHAR_RE.search(trimmed):
        violations.append("Avoid repeating the same character 4 or more times in a row.")

    if _SEQUENTIAL_RE.search(trimmed):
        violations.append("Avoid obvious sequential keyboard or numeric patterns.")

    if email_or_username:
        ident = email_or_username.strip().lower()
        local_part = ident.split("@", 1)[0]
        if len(local_part) >= 4 and local_part in lower_pw:
            violations.append("Password must not contain your email address or username.")

    checks_passed = 8 - min(8, len(violations))
    length_bonus = 20 if len(trimmed) >= 16 else (10 if len(trimmed) >= 12 else 0)
    score = max(0, min(100, int((checks_passed / 8) * 80) + length_bonus - (len(violations) * 10)))
    return PasswordValidationResult(valid=len(violations) == 0, score=score, violations=violations)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        alg, iters_s, salt_b64, dk_b64 = encoded_hash.split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iters_s))
        return hmac.compare_digest(actual, expected)
    except Exception:  # noqa: BLE001
        return False


def _utc_aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


async def initiate_password_reset(
    db: AsyncSession,
    *,
    email: str,
    request_ip_hash: str,
) -> str | None:
    """Create single-use 15m HMAC-hashed reset token and invalidate older active tokens."""
    settings = get_settings()
    normalized_email = email.strip().lower()
    account_h = hash_value(f"acct:{normalized_email}")
    now = datetime.now(timezone.utc)

    await db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.account_hash == account_h,
            PasswordResetToken.used_at.is_(None),
        )
        .values(used_at=now)
    )

    raw_token = secrets.token_urlsafe(32)
    tok_hash = hash_value(f"reset:{raw_token}")
    expires_at = now + timedelta(minutes=settings.password_reset_ttl_minutes)

    db.add(
        PasswordResetToken(
            account_hash=account_h,
            token_hash=tok_hash,
            request_ip_hash=request_ip_hash,
            expires_at=expires_at,
        )
    )
    db.add(
        SecurityEvent(
            actor_user_id=f"acct:{account_h[:16]}",
            layer="auth_reset",
            event_type="password_reset_requested",
            severity="info",
            ip_hash=request_ip_hash,
        )
    )
    await db.commit()

    if settings.password_reset_webhook_url and settings.password_reset_webhook_url.startswith("https://"):
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                await client.post(
                    settings.password_reset_webhook_url,
                    json={
                        "account_hash": account_h,
                        "reset_token": raw_token,
                        "expires_at": expires_at.isoformat(),
                    },
                )
        except Exception:  # noqa: BLE001
            pass

    return raw_token if settings.app_env != "production" else None


async def confirm_password_reset(
    db: AsyncSession,
    *,
    reset_token: str,
    new_password: str,
    request_ip_hash: str,
    email_hint: str | None = None,
) -> tuple[bool, str, list[str]]:
    """Verify reset token, enforce policy + no password reuse, update hash & revoke sessions."""
    policy = validate_password_policy(new_password, email_or_username=email_hint)
    if not policy.valid:
        return False, "Password does not meet security policy requirements.", policy.violations

    settings = get_settings()
    tok_hash = hash_value(f"reset:{reset_token.strip()}")
    now = datetime.now(timezone.utc)

    record = (
        await db.execute(select(PasswordResetToken).where(PasswordResetToken.token_hash == tok_hash))
    ).scalar_one_or_none()
    if not record:
        return False, "Invalid or expired password reset token.", []

    if record.used_at is not None or _utc_aware(record.expires_at) <= now:
        return False, "Password reset token has expired or already been used.", []

    if record.attempt_count >= settings.password_reset_max_attempts:
        record.used_at = now
        await db.commit()
        return False, "Password reset token locked after excessive verification attempts.", []

    cred = await db.get(PasswordCredential, record.account_hash)
    if cred and verify_password(new_password, cred.password_hash):
        return False, "New password must differ from your previously set password.", [
            "Cannot reuse your current password."
        ]

    record.used_at = now
    record.attempt_count += 1
    encoded_pw = hash_password(new_password)

    if cred:
        cred.password_hash = encoded_pw
    else:
        db.add(PasswordCredential(account_hash=record.account_hash, password_hash=encoded_pw))

    epoch = await db.get(UserSessionEpoch, record.account_hash)
    if epoch:
        epoch.revoked_before = now
    else:
        db.add(UserSessionEpoch(account_hash=record.account_hash, revoked_before=now))

    db.add(
        SecurityEvent(
            actor_user_id=f"acct:{record.account_hash[:16]}",
            layer="auth_reset",
            event_type="password_reset_completed",
            severity="medium",
            ip_hash=request_ip_hash,
        )
    )
    await db.commit()
    await abuse_store.revoke_account_before(record.account_hash, int(now.timestamp()))
    auth_cache.reset_for_tests()
    return True, "Password updated and active sessions revoked.", []
