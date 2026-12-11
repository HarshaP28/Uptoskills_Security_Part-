"""
Admin-Only Knowledge Base CRUD & Provenance Management (SR-28, SR-29).
Only users with `kb:write` / `kb:delete` (Admin role) can add, update, or delete KB documents.
"""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import KnowledgeChunk, KnowledgeDocument, SecurityEvent
from app.db.session import get_db
from app.security.auth import CallerIdentity, hash_value
from app.security.csrf_guard import enforce_csrf_for_cookie_auth
from app.security.input_guard import detect_sqli_or_xss, sanitize_user_text, validate_safe_external_url
from app.security.prompt_defense import detect_prompt_injection
from app.security.rag_retriever import sha256_str, split_into_verified_chunks
from app.security.rbac import require_permission

router = APIRouter(prefix="/api/ai/kb", tags=["knowledge-base"])


class KBDocIn(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    source_url: str = Field(min_length=8, max_length=1024)
    access_scope: str = Field(default="public", pattern="^(public|intern|admin)$")
    content: str = Field(min_length=15, max_length=100_000)
    approved: bool = True


@router.get("/documents")
async def list_kb_documents(
    _caller: CallerIdentity = Depends(require_permission("kb:read")),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    rows = (
        await db.execute(
            select(KnowledgeDocument)
            .where(KnowledgeDocument.deleted_at.is_(None))
            .order_by(KnowledgeDocument.updated_at.desc())
        )
    ).scalars().all()
    return [
        {
            "id": str(r.id),
            "title": r.title,
            "source_url": r.source_url,
            "access_scope": r.access_scope,
            "approved": r.approved,
            "content_sha256": r.content_sha256,
            "version": r.version,
            "created_by_admin": r.created_by_admin,
            "updated_at": r.updated_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/documents", status_code=status.HTTP_201_CREATED)
async def create_kb_document(
    body: KBDocIn,
    request: Request,
    caller: CallerIdentity = Depends(require_permission("kb:write")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    ok_url, url_err = validate_safe_external_url(body.source_url, resolve_dns=False)
    if not ok_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=url_err)

    clean_title = sanitize_user_text(body.title, max_len=300)
    clean_content = sanitize_user_text(body.content, max_len=100_000)
    bad_title, t_reason = detect_sqli_or_xss(body.title)
    bad_body, b_reason = detect_sqli_or_xss(body.content)
    if bad_title or bad_body:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unsafe KB input: {t_reason or b_reason}")
    inj, reason = detect_prompt_injection(clean_content)
    if inj:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unsafe KB content: {reason}")

    doc = KnowledgeDocument(
        title=clean_title,
        source_url=body.source_url.strip(),
        access_scope=body.access_scope,
        approved=body.approved,
        content_sha256=sha256_str(clean_content),
        version=1,
        created_by_admin=caller.user_id,
    )
    db.add(doc)
    await db.flush()

    chunks = split_into_verified_chunks(clean_content)
    for idx, c_text in enumerate(chunks):
        db.add(
            KnowledgeChunk(
                document_id=doc.id,
                chunk_index=idx,
                chunk_sha256=sha256_str(c_text),
                text=c_text,
            )
        )

    db.add(
        SecurityEvent(
            actor_user_id=caller.user_id,
            layer="kb_governance",
            event_type="kb_document_created",
            severity="info",
            ip_hash=hash_value(request.client.host if request.client else "unknown")[:24],
            details={"doc_id": str(doc.id), "source_url": doc.source_url},
        )
    )
    await db.commit()
    return {
        "id": str(doc.id),
        "title": doc.title,
        "source_url": doc.source_url,
        "content_sha256": doc.content_sha256,
        "chunk_count": len(chunks),
    }


@router.delete("/documents/{doc_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_kb_document(
    doc_id: UUID,
    request: Request,
    caller: CallerIdentity = Depends(require_permission("kb:delete")),
    db: AsyncSession = Depends(get_db),
) -> None:
    enforce_csrf_for_cookie_auth(request)
    doc = await db.get(KnowledgeDocument, doc_id)
    if not doc or doc.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="KB document not found")
    doc.deleted_at = datetime.now(timezone.utc)
    db.add(
        SecurityEvent(
            actor_user_id=caller.user_id,
            layer="kb_governance",
            event_type="kb_document_deleted",
            severity="info",
            ip_hash=hash_value(request.client.host if request.client else "unknown")[:24],
            details={"doc_id": str(doc.id)},
        )
    )
    await db.commit()
