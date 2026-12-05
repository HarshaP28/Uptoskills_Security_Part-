from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient


@pytest.mark.asyncio
async def test_vercel_frontend_ai_gateway_contract(fastapi_app):
    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        status_resp = await client.get("/api/ai/status")
        assert status_resp.status_code == 200
        s_json = status_resp.json()
        assert "mode" in s_json and "providers" in s_json

        # Public session creation & chat matching uptoskill-ai-chatbot.vercel.app payload
        sess = await client.post("/api/ai/session")
        assert sess.status_code == 200
        stoken = sess.json()["session_token"]

        chat = await client.post(
            "/api/ai/chat",
            headers={"X-Session-Token": stoken},
            json={
                "assistant": "public",
                "messages": [{"role": "user", "content": "What internships does UptoSkills offer?"}],
                "evidence": ["UptoSkills offers 3-6 month flexible remote internships across 30+ domains."],
            },
        )
        assert chat.status_code == 200
        body = chat.json()
        assert body["success"] is True
        assert body["grounded"] is True
        assert "internships" in body["answer"].lower()
        assert body["provider"]["mode"] in {"local", "cloud"}
