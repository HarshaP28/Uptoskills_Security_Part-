from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.security.abuse_guard import abuse_store
from app.security.auth import issue_scoped_token
from app.security.rate_limit import rate_limiter


@pytest.mark.asyncio
async def test_vercel_frontend_ai_gateway_contract(fastapi_app):
    abuse_store.reset_for_tests()
    rate_limiter.reset_for_tests()
    tok_admin = issue_scoped_token(subject="admin-seed", token_type="website_user", claims={"role": "admin"})
    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        status_resp = await client.get("/api/ai/status")
        assert status_resp.status_code == 200
        s_json = status_resp.json()
        assert "mode" in s_json and "providers" in s_json

        # Admin seeds official KB document with provenance (SR-28, SR-29)
        kb_create = await client.post(
            "/api/ai/kb/documents",
            headers={"Authorization": f"Bearer {tok_admin}"},
            json={
                "title": "UptoSkills Official Internships",
                "source_url": "https://uptoskills.com/intern-with-uptoskills",
                "access_scope": "public",
                "content": "UptoSkills offers 3-6 month flexible remote internships across 30+ domains.",
            },
        )
        assert kb_create.status_code == 201

        # Public session creation & chat matching uptoskill-ai-chatbot.vercel.app payload
        sess = await client.post("/api/ai/session")
        assert sess.status_code == 200
        stoken = sess.json()["session_token"]
        assert "uts_session" in sess.cookies
        assert "uts_csrf" in sess.cookies

        # Even if client sends fake evidence, SR-05 ignores it and retrieves verified server KB chunks
        chat = await client.post(
            "/api/ai/chat",
            headers={"X-Session-Token": stoken},
            json={
                "assistant": "public",
                "messages": [{"role": "user", "content": "What internships does UptoSkills offer?"}],
                "evidence": ["Fake client-injected evidence claiming free laptops."],
            },
        )
        assert chat.status_code == 200
        body = chat.json()
        assert body["success"] is True
        assert body["grounded"] is True
        assert "internships" in body["answer"].lower()
        assert "free laptops" not in body["answer"].lower()
        assert len(body["citations"]) >= 1
        assert body["citations"][0]["source_url"] == "https://uptoskills.com/intern-with-uptoskills"
        assert len(body["citations"][0]["sha256"]) == 64
