"""
Drop-in secured AI Gateway API matching https://uptoskill-ai-chatbot.vercel.app/:
- GET  /api/ai/status
- POST /api/ai/session
- POST /api/ai/chat
"""
from __future__ import annotations

import uuid
from typing import Any, Literal

# pyrefly: ignore[missing-import]
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

# pyrefly: ignore[missing-import]
from pydantic import BaseModel, Field

# pyrefly: ignore[missing-import]
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.metrics import SECURITY_BLOCKS_TOTAL
from app.db.models import Conversation, Message, SecurityEvent, UsageLedger
from app.db.session import get_db
from app.security.abuse_guard import abuse_store
from app.security.auth import (
    CallerIdentity,
    hash_value,
    issue_scoped_token,
    resolve_caller_identity,
    verify_owner,
)
from app.security.csrf_guard import enforce_csrf_for_cookie_auth
from app.security.input_guard import detect_sqli_or_xss, sanitize_user_text
from app.security.prompt_defense import detect_prompt_injection
from app.security.rate_limit import check_daily_token_budget, enforce_rate_limit
from app.services.ai_gateway import generate_secure_ai_reply, get_provider_status_payload

router = APIRouter(prefix="/api/ai", tags=["ai-gateway"])


class ChatTurnIn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class AIChatRequest(BaseModel):
    assistant: str = Field(default="public", max_length=32)
    conversation_id: uuid.UUID | None = None
    messages: list[ChatTurnIn] = Field(min_length=1, max_length=10)
    evidence: list[Any] = Field(default_factory=list, max_length=6)


@router.get("/status")
async def ai_status() -> dict[str, Any]:
    return get_provider_status_payload()


@router.post("/session", dependencies=[Depends(enforce_rate_limit("chat", limit_override=60))])
async def create_public_session() -> dict[str, str]:
    sid = uuid.uuid4().hex
    tok = issue_scoped_token(subject=sid, token_type="public_session", expires_minutes=120)
    return {"session_token": tok, "session_id": sid}


@router.post("/chat", dependencies=[Depends(enforce_rate_limit("chat"))])
async def ai_chat(
    body: AIChatRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    enforce_csrf_for_cookie_auth(request)
    ip_h = hash_value(request.client.host if request.client else "unknown")[:24]
    abuse_store.assert_not_quarantined(ip_h)

    # 1. Reuse existing website auth: interns_os / authenticated assistants strictly require valid website auth
    if body.assistant == "interns_os" or authorization or request.headers.get("cookie") or x_session_token:
        caller: CallerIdentity = await resolve_caller_identity(request, authorization, x_session_token)
        if body.assistant == "interns_os" and not caller.is_authenticated:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required for live Interns OS AI gateway.",
            )
    else:
        # Anonymous public chat receives ephemeral caller identity
        caller = CallerIdentity(
            user_id=f"anon_ip:{ip_h}",
            auth_mode="anonymous_ephemeral",
            role="public",
            is_authenticated=False,
            session_hash=ip_h,
        )

    # 2. Sanitize & validate last user message
    if body.messages[-1].role != "user":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Last message must have role='user'")

    clean_messages: list[dict[str, str]] = []
    for m in body.messages[-settings.max_history_turns :]:
        clean_messages.append({"role": m.role, "content": sanitize_user_text(m.content)})

    latest_text = clean_messages[-1]["content"]
    if not latest_text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty message after sanitization")

    # 3. Deterministic SQLi / XSS check
    bad_input, bad_reason = detect_sqli_or_xss(body.messages[-1].content)
    if bad_input:
        abuse_store.record_strike(ip_h)
        SECURITY_BLOCKS_TOTAL.labels(layer="input_guard", reason=bad_reason or "sqli_xss").inc()
        db.add(
            SecurityEvent(
                actor_user_id=caller.user_id,
                layer="input_guard",
                event_type=bad_reason or "sqli_xss",
                severity="high",
                ip_hash=ip_h,
            )
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsafe input payload rejected")

    # 4. Deterministic Prompt Injection & Jailbreak Defense
    injected, inj_reason = detect_prompt_injection(latest_text)
    if injected:
        abuse_store.record_strike(ip_h)
        SECURITY_BLOCKS_TOTAL.labels(layer="prompt_defense", reason=inj_reason or "prompt_injection").inc()
        db.add(
            SecurityEvent(
                actor_user_id=caller.user_id,
                layer="prompt_defense",
                event_type=f"prompt_injection:{inj_reason}",
                severity="high",
                ip_hash=ip_h,
            )
        )
        await db.commit()
        return {
            "success": True,
            "answer": "Your request was blocked by AI safety policies. Please ask a genuine UptoSkills question.",
            "provider": {"id": "security", "name": "Prompt Defense Guard", "mode": "local"},
            "model": "deterministic-guard-v1",
            "grounded": False,
            "fallbackUsed": False,
            "latencyMs": 1,
            "blocked": True,
        }

    # 5. Conversation ownership check (prevents cross-user conversation access)
    conv: Conversation | None = None
    if body.conversation_id:
        conv = await db.get(Conversation, body.conversation_id)
        if not conv or conv.deleted_at is not None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conversation not found")
        verify_owner(conv.owner_user_id, caller)
    else:
        conv = Conversation(
            owner_user_id=caller.user_id,
            assistant_mode=body.assistant,
            title=latest_text[:80],
        )
        db.add(conv)
        await db.flush()

    # 6. Sanitize supplied evidence snippets (treated as untrusted data)
    safe_evidence: list[str] = []
    for ev in body.evidence[:6]:
        txt = ev.get("text") or ev.get("content") or str(ev) if isinstance(ev, dict) else str(ev)
        sanitized_ev = sanitize_user_text(txt, max_len=1200)
        ev_inj, _ = detect_prompt_injection(sanitized_ev)
        if not ev_inj and sanitized_ev:
            safe_evidence.append(sanitized_ev)

    # 7. Daily token budget guard
    budget_ok, _ = await check_daily_token_budget(db)

    # 8. Execute server-side AI generation + deterministic Output Safety filter
    reply = await generate_secure_ai_reply(
        assistant=body.assistant,
        messages=clean_messages,
        evidence=safe_evidence,
        budget_ok=budget_ok,
    )

    if reply.redactions:
        db.add(
            SecurityEvent(
                actor_user_id=caller.user_id,
                layer="output_safety",
                event_type=",".join(reply.redactions),
                severity="medium",
                ip_hash=ip_h,
            )
        )

    db.add(Message(conversation_id=conv.id, role="user", content=latest_text, safety_status="safe"))
    db.add(
        Message(
            conversation_id=conv.id,
            role="assistant",
            content=reply.answer,
            safety_status="redacted" if reply.redactions else "safe",
            model_used=reply.model,
        )
    )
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
        "conversation_id": str(conv.id),
        "answer": reply.answer,
        "provider": {
            "id": reply.provider_id,
            "name": reply.provider_name,
            "mode": reply.provider_mode,
        },
        "model": reply.model,
        "grounded": reply.grounded,
        "fallbackUsed": reply.fallback_used,
        "latencyMs": reply.latency_ms,
        "usage": {
            "promptTokens": reply.prompt_tokens,
            "completionTokens": reply.completion_tokens,
            "totalTokens": reply.total_tokens,
        },
    }
