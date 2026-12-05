"""Voice processing security guard: explicit consent, short-lived tokens, PCM bounds & zero audio retention."""
from __future__ import annotations

import math
import struct
from uuid import UUID

from app.core.config import get_settings
from app.security.auth import CallerIdentity, issue_scoped_token, verify_scoped_token

MAX_AUDIO_FRAME_BYTES = 64_000  # 2 seconds of 16kHz 16-bit mono PCM


def mint_voice_session_token(
    *,
    voice_session_id: UUID,
    conversation_id: UUID,
    caller: CallerIdentity,
    language: str,
    mic_consent_granted: bool,
) -> tuple[str, int, bool]:
    if not mic_consent_granted:
        raise ValueError("Explicit microphone consent is required before starting voice mode")

    settings = get_settings()
    token = issue_scoped_token(
        subject=str(voice_session_id),
        token_type="voice_ws",
        claims={
            "conversation_id": str(conversation_id),
            "user_id": caller.user_id,
            "role": caller.role,
            "language": language,
        },
        expires_minutes=15,
    )
    return token, settings.voice_max_duration_seconds, settings.retain_raw_audio


async def verify_voice_ws_token(token: str, voice_session_id: UUID) -> dict:
    payload = await verify_scoped_token(token, expected_type="voice_ws")
    if payload.get("sub") != str(voice_session_id):
        raise ValueError("Voice session token mismatch")
    return payload


def validate_pcm16_frame(frame_bytes: bytes) -> float:
    """Validate audio frame bounds & alignment; returns RMS energy without persisting audio."""
    if not frame_bytes or len(frame_bytes) > MAX_AUDIO_FRAME_BYTES:
        raise ValueError("Audio frame empty or exceeds max size")
    if len(frame_bytes) % 2 != 0:
        raise ValueError("PCM16 audio frame must be 2-byte aligned")
    count = len(frame_bytes) // 2
    samples = struct.unpack(f"<{count}h", frame_bytes)
    return math.sqrt(sum(s * s for s in samples) / max(1, count))
