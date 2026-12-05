"""
Server-Side RAG Retriever & Provenance Engine (SR-05, SR-29).
- Never trusts evidence sent by the browser/frontend.
- Retrieves ONLY server-stored, admin-approved chunks matching caller's RBAC scope.
- Validates cryptographic SHA-256 integrity and returns full source provenance.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import KnowledgeChunk, KnowledgeDocument


@dataclass
class ProvenanceChunk:
    doc_id: str
    chunk_id: str
    title: str
    source_url: str
    sha256: str
    text: str
    score: float


def sha256_str(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def split_into_verified_chunks(text: str, max_chars: int = 500) -> list[str]:
    paras = [p.strip() for p in re.split(r"\n\n+", (text or "").strip()) if p.strip()]
    chunks: list[str] = []
    buf = ""
    for p in paras:
        if len(buf) + len(p) + 2 <= max_chars:
            buf = f"{buf}\n\n{p}".strip()
        else:
            if buf:
                chunks.append(buf)
            buf = p[:max_chars]
    if buf:
        chunks.append(buf)
    return chunks


def allowed_kb_scopes_for_role(role: str) -> list[str]:
    r = (role or "public").lower()
    if r == "admin":
        return ["public", "intern", "admin"]
    if r == "intern":
        return ["public", "intern"]
    return ["public"]


async def retrieve_verified_server_chunks(
    db: AsyncSession,
    *,
    query: str,
    caller_role: str,
    top_k: int = 3,
) -> list[ProvenanceChunk]:
    allowed_scopes = allowed_kb_scopes_for_role(caller_role)
    stmt = (
        select(KnowledgeChunk, KnowledgeDocument)
        .join(KnowledgeDocument, KnowledgeDocument.id == KnowledgeChunk.document_id)
        .where(
            KnowledgeDocument.approved.is_(True),
            KnowledgeDocument.deleted_at.is_(None),
            KnowledgeDocument.access_scope.in_(allowed_scopes),
        )
    )
    rows = (await db.execute(stmt)).all()
    if not rows:
        return []

    q_words = {w for w in re.findall(r"\w+", query.lower()) if len(w) > 2}
    scored: list[ProvenanceChunk] = []
    for chunk, doc in rows:
        # Integrity check: verify stored chunk hash matches content
        if sha256_str(chunk.text) != chunk.chunk_sha256:
            continue
        doc_words = set(re.findall(r"\w+", f"{doc.title} {chunk.text}".lower()))
        overlap = len(q_words & doc_words)
        if overlap == 0:
            continue
        score = round(overlap / max(1, len(q_words)), 4)
        scored.append(
            ProvenanceChunk(
                doc_id=str(doc.id),
                chunk_id=str(chunk.id),
                title=doc.title,
                source_url=doc.source_url,
                sha256=chunk.chunk_sha256,
                text=chunk.text,
                score=score,
            )
        )

    scored.sort(key=lambda c: c.score, reverse=True)
    return scored[:top_k]
