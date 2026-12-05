"""Cross-user isolated conversation history & DPDP deletion APIs."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Conversation, Message
from app.db.session import get_db
from app.security.auth import CallerIdentity, resolve_caller_identity, verify_owner

router = APIRouter(prefix="/api/ai/conversations", tags=["conversations"])


@router.get("")
async def list_my_conversations(
    caller: CallerIdentity = Depends(resolve_caller_identity),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    q = (
        select(Conversation)
        .where(Conversation.owner_user_id == caller.user_id, Conversation.deleted_at.is_(None))
        .order_by(Conversation.updated_at.desc())
        .limit(50)
    )
    rows = (await db.execute(q)).scalars().all()
    return [
        {
            "id": str(r.id),
            "title": r.title,
            "assistant_mode": r.assistant_mode,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/{conversation_id}/messages")
async def get_my_conversation_messages(
    conversation_id: UUID,
    caller: CallerIdentity = Depends(resolve_caller_identity),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    conv = await db.get(Conversation, conversation_id)
    if not conv or conv.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found")
    verify_owner(conv.owner_user_id, caller)

    q = (
        select(Message)
        .where(Message.conversation_id == conversation_id)
        .order_by(Message.created_at.asc())
        .limit(100)
    )
    rows = (await db.execute(q)).scalars().all()
    return [
        {
            "id": str(m.id),
            "role": m.role,
            "content": m.content,
            "safety_status": m.safety_status,
            "created_at": m.created_at.isoformat(),
        }
        for m in rows
    ]


@router.delete("/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_my_conversation(
    conversation_id: UUID,
    caller: CallerIdentity = Depends(resolve_caller_identity),
    db: AsyncSession = Depends(get_db),
) -> None:
    conv = await db.get(Conversation, conversation_id)
    if not conv or conv.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found")
    verify_owner(conv.owner_user_id, caller)
    conv.deleted_at = datetime.now(timezone.utc)
    await db.commit()
