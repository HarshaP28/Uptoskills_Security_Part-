"""
Data Privacy, Retention & Subject Rights Governance (GDPR / India DPDP Act aligned).
- Zero raw audio retention
- Automated purge of soft-deleted conversations, PDFs, old logs, and expired reset tokens
- Authenticated user DSAR export & self-service Right-to-Erasure
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models import (
    Conversation,
    KnowledgeDocument,
    Message,
    PasswordResetToken,
    SecurityEvent,
    UploadedDocument,
    UsageLedger,
)


def get_privacy_policy_manifest() -> dict:
    settings = get_settings()
    return {
        "policy_version": "2026.12",
        "zero_raw_audio_retention": not settings.retain_raw_audio,
        "pii_minimization_before_llm": True,
        "third_party_ai_training_opt_out": True,
        "retention_schedule": {
            "active_conversations_days": settings.retention_conversations_days,
            "soft_deleted_grace_days": settings.retention_soft_deleted_grace_days,
            "security_events_days": settings.retention_security_events_days,
            "usage_ledger_days": settings.retention_usage_ledger_days,
            "password_reset_tokens_hours": settings.retention_reset_tokens_hours,
        },
        "user_rights_endpoints": {
            "export_my_data": "/api/ai/privacy/my-data",
            "erase_my_data": "/api/ai/privacy/my-data",
        },
    }


async def enforce_retention_policy(db: AsyncSession, *, dry_run: bool = False) -> dict:
    settings = get_settings()
    now = datetime.now(timezone.utc)

    soft_cutoff = now - timedelta(days=settings.retention_soft_deleted_grace_days)
    active_conv_cutoff = now - timedelta(days=settings.retention_conversations_days)
    sec_cutoff = now - timedelta(days=settings.retention_security_events_days)
    usage_cutoff = now - timedelta(days=settings.retention_usage_ledger_days)
    reset_cutoff = now - timedelta(hours=settings.retention_reset_tokens_hours)

    conv_purge_q = select(Conversation.id).where(
        Conversation.deleted_at.is_not(None),
        Conversation.deleted_at < soft_cutoff,
    )
    conv_expire_q = select(Conversation.id).where(
        Conversation.deleted_at.is_(None),
        Conversation.updated_at < active_conv_cutoff,
    )
    doc_purge_q = select(UploadedDocument.id).where(
        UploadedDocument.deleted_at.is_not(None),
        UploadedDocument.deleted_at < soft_cutoff,
    )
    kb_purge_q = select(KnowledgeDocument.id).where(
        KnowledgeDocument.deleted_at.is_not(None),
        KnowledgeDocument.deleted_at < soft_cutoff,
    )
    reset_purge_q = select(PasswordResetToken.id).where(PasswordResetToken.expires_at < reset_cutoff)
    events_purge_q = select(SecurityEvent.id).where(SecurityEvent.created_at < sec_cutoff)
    usage_purge_q = select(UsageLedger.id).where(UsageLedger.created_at < usage_cutoff)

    conv_purge_ids = list((await db.execute(conv_purge_q)).scalars().all())
    conv_expire_ids = list((await db.execute(conv_expire_q)).scalars().all())
    doc_purge_ids = list((await db.execute(doc_purge_q)).scalars().all())
    kb_purge_ids = list((await db.execute(kb_purge_q)).scalars().all())
    reset_purge_ids = list((await db.execute(reset_purge_q)).scalars().all())
    event_purge_ids = list((await db.execute(events_purge_q)).scalars().all())
    usage_purge_ids = list((await db.execute(usage_purge_q)).scalars().all())

    if not dry_run:
        if conv_expire_ids:
            await db.execute(
                update(Conversation).where(Conversation.id.in_(conv_expire_ids)).values(deleted_at=now)
            )
        if conv_purge_ids:
            await db.execute(delete(Conversation).where(Conversation.id.in_(conv_purge_ids)))
        if doc_purge_ids:
            await db.execute(delete(UploadedDocument).where(UploadedDocument.id.in_(doc_purge_ids)))
        if kb_purge_ids:
            await db.execute(delete(KnowledgeDocument).where(KnowledgeDocument.id.in_(kb_purge_ids)))
        if reset_purge_ids:
            await db.execute(delete(PasswordResetToken).where(PasswordResetToken.id.in_(reset_purge_ids)))
        if event_purge_ids:
            await db.execute(delete(SecurityEvent).where(SecurityEvent.id.in_(event_purge_ids)))
        if usage_purge_ids:
            await db.execute(delete(UsageLedger).where(UsageLedger.id.in_(usage_purge_ids)))
        await db.commit()

    return {
        "dry_run": dry_run,
        "executed_at": now.isoformat(),
        "conversations_expired": len(conv_expire_ids),
        "conversations_purged": len(conv_purge_ids),
        "uploaded_documents_purged": len(doc_purge_ids),
        "kb_documents_purged": len(kb_purge_ids),
        "reset_tokens_purged": len(reset_purge_ids),
        "security_events_purged": len(event_purge_ids),
        "usage_records_purged": len(usage_purge_ids),
    }


async def export_user_privacy_data(db: AsyncSession, *, user_id: str) -> dict:
    convs = (
        await db.execute(
            select(Conversation)
            .where(Conversation.owner_user_id == user_id)
            .order_by(Conversation.created_at.desc())
        )
    ).scalars().all()

    conv_exports: list[dict] = []
    for conv in convs:
        msgs = (
            await db.execute(
                select(Message).where(Message.conversation_id == conv.id).order_by(Message.created_at.asc())
            )
        ).scalars().all()
        conv_exports.append(
            {
                "conversation_id": str(conv.id),
                "assistant_mode": conv.assistant_mode,
                "title": conv.title,
                "deleted_at": conv.deleted_at.isoformat() if conv.deleted_at else None,
                "created_at": conv.created_at.isoformat(),
                "messages": [
                    {
                        "role": m.role,
                        "content": m.content,
                        "safety_status": m.safety_status,
                        "created_at": m.created_at.isoformat(),
                    }
                    for m in msgs
                ],
            }
        )

    docs = (
        await db.execute(
            select(UploadedDocument)
            .where(UploadedDocument.owner_user_id == user_id)
            .order_by(UploadedDocument.created_at.desc())
        )
    ).scalars().all()

    total_tokens = int(
        (
            await db.execute(
                select(func.coalesce(func.sum(UsageLedger.total_tokens), 0)).where(
                    UsageLedger.actor_user_id == user_id
                )
            )
        ).scalar()
        or 0
    )

    return {
        "user_id": user_id,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "conversations": conv_exports,
        "uploaded_documents": [
            {
                "document_id": str(d.id),
                "filename": d.filename,
                "sha256": d.sha256_digest,
                "byte_size": d.byte_size,
                "created_at": d.created_at.isoformat(),
            }
            for d in docs
        ],
        "usage_summary": {"total_tokens": total_tokens},
    }


async def erase_user_privacy_data(db: AsyncSession, *, user_id: str, ip_hash: str) -> dict:
    conv_ids = list(
        (await db.execute(select(Conversation.id).where(Conversation.owner_user_id == user_id))).scalars().all()
    )
    doc_ids = list(
        (await db.execute(select(UploadedDocument.id).where(UploadedDocument.owner_user_id == user_id))).scalars().all()
    )

    if conv_ids:
        await db.execute(delete(Conversation).where(Conversation.id.in_(conv_ids)))
    if doc_ids:
        await db.execute(delete(UploadedDocument).where(UploadedDocument.id.in_(doc_ids)))
    await db.execute(delete(UsageLedger).where(UsageLedger.actor_user_id == user_id))

    db.add(
        SecurityEvent(
            actor_user_id=user_id,
            layer="privacy_erasure",
            event_type="dsar_user_erasure_completed",
            severity="info",
            ip_hash=ip_hash,
            details={"conversations_deleted": len(conv_ids), "documents_deleted": len(doc_ids)},
        )
    )
    await db.commit()
    return {
        "status": "erased",
        "conversations_deleted": len(conv_ids),
        "documents_deleted": len(doc_ids),
    }
