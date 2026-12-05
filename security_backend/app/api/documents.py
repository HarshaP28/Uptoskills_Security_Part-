"""Secured document upload endpoint with magic-byte, MIME, size, and injection scanning."""
from __future__ import annotations

# pyrefly: ignore[missing-import]
from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status

# pyrefly: ignore[missing-import]
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.metrics import SECURITY_BLOCKS_TOTAL
from app.db.models import SecurityEvent, UploadedDocument
from app.db.session import get_db
from app.security.auth import CallerIdentity, hash_value, require_authenticated_user
from app.security.csrf_guard import enforce_csrf_for_cookie_auth
from app.security.rate_limit import enforce_rate_limit
from app.security.upload_guard import validate_and_extract_upload

router = APIRouter(prefix="/api/ai/documents", tags=["documents"])


@router.post(
    "/upload",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit("upload"))],
)
async def upload_study_document(
    request: Request,
    file: UploadFile = File(...),
    caller: CallerIdentity = Depends(require_authenticated_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    raw = await file.read()
    try:
        validated = validate_and_extract_upload(
            filename=file.filename or "",
            content_type=file.content_type,
            raw_bytes=raw,
        )
    except ValueError as exc:
        SECURITY_BLOCKS_TOTAL.labels(layer="upload_guard", reason="rejected_upload").inc()
        ip_h = hash_value(request.client.host if request.client else "unknown")[:24]
        db.add(
            SecurityEvent(
                actor_user_id=caller.user_id,
                layer="upload_guard",
                event_type="upload_rejected",
                severity="high",
                ip_hash=ip_h,
                details={"reason": str(exc)[:200]},
            )
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    doc = UploadedDocument(
        owner_user_id=caller.user_id,
        filename=validated.safe_filename,
        sha256_digest=validated.sha256_digest,
        byte_size=validated.byte_size,
        extracted_text=validated.extracted_text,
    )
    db.add(doc)
    await db.commit()
    await db.refresh(doc)
    return {
        "document_id": str(doc.id),
        "filename": doc.filename,
        "sha256": doc.sha256_digest,
        "byte_size": doc.byte_size,
    }
