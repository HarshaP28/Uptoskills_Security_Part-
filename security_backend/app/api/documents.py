"""Secured document upload & owner-isolated document access endpoints (SR-02, SR-03)."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.metrics import SECURITY_BLOCKS_TOTAL
from app.db.models import SecurityEvent, UploadedDocument
from app.db.session import get_db
from app.security.auth import CallerIdentity, hash_value, verify_owner
from app.security.csrf_guard import enforce_csrf_for_cookie_auth
from app.security.rate_limit import enforce_rate_limit
from app.security.rbac import require_permission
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
    caller: CallerIdentity = Depends(require_permission("documents:upload_own")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    settings = get_settings()
    # Read bounded bytes so oversized uploads cannot exhaust server RAM
    raw = await file.read(settings.max_upload_bytes + 1)
    try:
        validated = await asyncio.to_thread(
            validate_and_extract_upload,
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


@router.get("")
async def list_my_documents(
    caller: CallerIdentity = Depends(require_permission("documents:upload_own")),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    rows = (
        await db.execute(
            select(UploadedDocument)
            .where(UploadedDocument.owner_user_id == caller.user_id, UploadedDocument.deleted_at.is_(None))
            .order_by(UploadedDocument.created_at.desc())
        )
    ).scalars().all()
    return [
        {"document_id": str(r.id), "filename": r.filename, "sha256": r.sha256_digest, "byte_size": r.byte_size}
        for r in rows
    ]


@router.get("/{doc_id}")
async def get_my_document(
    doc_id: UUID,
    caller: CallerIdentity = Depends(require_permission("documents:upload_own")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    doc = await db.get(UploadedDocument, doc_id)
    if not doc or doc.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
    verify_owner(doc.owner_user_id, caller)
    return {
        "document_id": str(doc.id),
        "filename": doc.filename,
        "sha256": doc.sha256_digest,
        "byte_size": doc.byte_size,
    }


@router.delete("/{doc_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_my_document(
    doc_id: UUID,
    request: Request,
    caller: CallerIdentity = Depends(require_permission("documents:upload_own")),
    db: AsyncSession = Depends(get_db),
) -> None:
    enforce_csrf_for_cookie_auth(request)
    doc = await db.get(UploadedDocument, doc_id)
    if not doc or doc.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
    verify_owner(doc.owner_user_id, caller)
    doc.deleted_at = datetime.now(timezone.utc)
    await db.commit()
