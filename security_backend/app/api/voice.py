"""Secured real-time voice processing endpoints with consent, short-lived tokens, & zero audio retention."""
from __future__ import annotations

import base64
import uuid
from typing import Literal

# pyrefly: ignore[missing-import]
import jwt

# pyrefly: ignore[missing-import]
from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, status

# pyrefly: ignore[missing-import]
from pydantic import BaseModel, Field

# pyrefly: ignore[missing-import]
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.metrics import SECURITY_BLOCKS_TOTAL
from app.db.models import Conversation, Message, SecurityEvent, UsageLedger
from app.db.session import get_db, get_session_factory
from app.security.auth import CallerIdentity, hash_value, verify_owner
from app.security.csrf_guard import enforce_csrf_for_cookie_auth
from app.security.input_guard import detect_sqli_or_xss, sanitize_user_text
from app.security.prompt_defense import detect_prompt_injection
from app.security.rate_limit import check_daily_token_budget, enforce_rate_limit
from app.security.rbac import require_permission
from app.security.voice_guard import (
    mint_voice_session_token,
    validate_pcm16_frame,
    verify_voice_ws_token,
)
from app.services.ai_gateway import generate_secure_ai_reply

router = APIRouter(prefix="/api/ai/voice", tags=["voice"])


class VoiceTokenIn(BaseModel):
    conversation_id: uuid.UUID | None = None
    language: Literal["en", "hi", "kn"] = "en"
    mic_consent_granted: bool = False


class VoiceTurnIn(BaseModel):
    conversation_id: uuid.UUID
    transcript: str = Field(min_length=1, max_length=2000)


@router.post("/token", dependencies=[Depends(enforce_rate_limit("voice"))])
async def create_voice_token(
    body: VoiceTokenIn,
    request: Request,
    caller: CallerIdentity = Depends(require_permission("voice:use")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    if body.conversation_id:
        conv = await db.get(Conversation, body.conversation_id)
        if not conv or conv.deleted_at is not None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found")
        verify_owner(conv.owner_user_id, caller)
    else:
        conv = Conversation(owner_user_id=caller.user_id, assistant_mode="voice", title="Voice Session")
        db.add(conv)
        await db.commit()
        await db.refresh(conv)

    voice_sid = uuid.uuid4()
    try:
        ws_token, max_dur, retained = mint_voice_session_token(
            voice_session_id=voice_sid,
            conversation_id=conv.id,
            caller=caller,
            language=body.language,
            mic_consent_granted=body.mic_consent_granted,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return {
        "voice_session_id": str(voice_sid),
        "conversation_id": str(conv.id),
        "ws_url": f"/api/ai/voice/ws/{voice_sid}?token={ws_token}",
        "max_duration_seconds": max_dur,
        "audio_retained": retained,
    }


@router.post("/turn", dependencies=[Depends(enforce_rate_limit("voice"))])
async def secure_voice_turn(
    body: VoiceTurnIn,
    request: Request,
    caller: CallerIdentity = Depends(require_permission("voice:use")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    conv = await db.get(Conversation, body.conversation_id)
    if not conv or conv.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found")
    verify_owner(conv.owner_user_id, caller)

    clean = sanitize_user_text(body.transcript)
    bad, bad_reason = detect_sqli_or_xss(body.transcript)
    inj, inj_reason = detect_prompt_injection(clean)
    if bad or inj:
        ip_h = hash_value(request.client.host if request.client else "unknown")[:24]
        SECURITY_BLOCKS_TOTAL.labels(layer="voice_guard", reason=bad_reason or inj_reason or "blocked").inc()
        db.add(
            SecurityEvent(
                actor_user_id=caller.user_id,
                layer="voice_guard",
                event_type=bad_reason or f"prompt_injection:{inj_reason}",
                severity="high",
                ip_hash=ip_h,
            )
        )
        await db.commit()
        return {
            "success": True,
            "answer": "Your voice request was blocked by AI safety policies.",
            "blocked": True,
            "audio_retained": False,
        }

    budget_ok, _ = await check_daily_token_budget(db, actor_user_id=caller.user_id)
    reply = await generate_secure_ai_reply(
        assistant="voice",
        messages=[{"role": "user", "content": clean}],
        evidence=[],
        budget_ok=budget_ok,
    )
    db.add(Message(conversation_id=conv.id, role="user", content=clean, safety_status="safe"))
    db.add(Message(conversation_id=conv.id, role="assistant", content=reply.answer, safety_status="safe"))
    db.add(
        UsageLedger(
            actor_user_id=caller.user_id,
            provider=reply.provider_id,
            model=reply.model,
            prompt_tokens=reply.prompt_tokens,
            completion_tokens=reply.completion_tokens,
            total_tokens=reply.total_tokens,
            blocked_or_fallback=reply.fallback_used,
        )
    )
    await db.commit()
    return {
        "success": True,
        "answer": reply.answer,
        "blocked": False,
        "audio_retained": False,
    }


@router.websocket("/ws/{voice_session_id}")
async def voice_ws(
    websocket: WebSocket,
    voice_session_id: uuid.UUID,
    token: str = Query(...),
) -> None:
    try:
        payload = await verify_voice_ws_token(token, voice_session_id)
    except (jwt.PyJWTError, ValueError):
        await websocket.close(code=4401)
        return

    settings = get_settings()
    await websocket.accept()
    await websocket.send_json({"type": "session_ready", "audio_retained": settings.retain_raw_audio})

    conv_id = uuid.UUID(payload["conversation_id"])
    user_id = str(payload["user_id"])

    try:
        while True:
            msg = await websocket.receive_json()
            mtype = msg.get("type")
            if mtype == "end":
                await websocket.send_json({"type": "session_ended"})
                break
            if mtype == "audio_chunk":
                raw = base64.b64decode(msg.get("pcm16_b64", ""))
                rms = validate_pcm16_frame(raw)
                await websocket.send_json({"type": "vad_ack", "rms": round(rms, 2), "audio_retained": False})
            elif mtype == "transcript":
                raw_transcript = str(msg.get("text", ""))
                clean = sanitize_user_text(raw_transcript)
                bad, _ = detect_sqli_or_xss(raw_transcript)
                inj, _ = detect_prompt_injection(clean)
                if bad or inj:
                    await websocket.send_json(
                        {"type": "assistant_turn", "answer": "Blocked by AI safety policy.", "blocked": True}
                    )
                    continue
                async with get_session_factory()() as db:
                    budget_ok, _ = await check_daily_token_budget(db, actor_user_id=user_id)
                    reply = await generate_secure_ai_reply(
                        assistant="voice",
                        messages=[{"role": "user", "content": clean}],
                        evidence=[],
                        budget_ok=budget_ok,
                    )
                    db.add(Message(conversation_id=conv_id, role="user", content=clean, safety_status="safe"))
                    db.add(Message(conversation_id=conv_id, role="assistant", content=reply.answer, safety_status="safe"))
                    db.add(
                        UsageLedger(
                            actor_user_id=user_id,
                            provider=reply.provider_id,
                            model=reply.model,
                            prompt_tokens=reply.prompt_tokens,
                            completion_tokens=reply.completion_tokens,
                            total_tokens=reply.total_tokens,
                            blocked_or_fallback=reply.fallback_used,
                        )
                    )
                    await db.commit()
                await websocket.send_json(
                    {"type": "assistant_turn", "answer": reply.answer, "blocked": False, "user": user_id}
                )
    except Exception:  # noqa: BLE001
        pass
