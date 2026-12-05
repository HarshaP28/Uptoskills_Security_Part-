"""
Role-Based Access Control (SR-02): Explicit least-privilege permission matrix
for public, user/student, intern, security_auditor, and admin roles.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException, status

from app.core.metrics import AUTH_FAILURES_TOTAL
from app.security.auth import CallerIdentity, resolve_caller_identity

RBAC_MATRIX: dict[str, frozenset[str]] = {
    "public": frozenset({"ai:public", "conversations:own"}),
    "user": frozenset({"ai:public", "conversations:own", "documents:upload_own", "voice:use"}),
    "student": frozenset({"ai:public", "conversations:own", "documents:upload_own", "voice:use"}),
    "intern": frozenset(
        {"ai:public", "ai:interns_os", "conversations:own", "documents:upload_own", "voice:use"}
    ),
    "security_auditor": frozenset({"ai:public", "kb:read", "security:read"}),
    "admin": frozenset(
        {
            "ai:public",
            "ai:interns_os",
            "conversations:own",
            "documents:upload_own",
            "voice:use",
            "kb:read",
            "kb:write",
            "kb:delete",
            "security:read",
        }
    ),
}


def has_permission(role: str, permission: str) -> bool:
    perms = RBAC_MATRIX.get((role or "").lower(), frozenset())
    return permission in perms


def require_permission(permission: str):
    async def _dep(caller: CallerIdentity = Depends(resolve_caller_identity)) -> CallerIdentity:
        if not has_permission(caller.role, permission):
            AUTH_FAILURES_TOTAL.labels(reason=f"rbac_denied:{permission}").inc()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: role '{caller.role}' lacks '{permission}'.",
            )
        return caller

    return _dep
