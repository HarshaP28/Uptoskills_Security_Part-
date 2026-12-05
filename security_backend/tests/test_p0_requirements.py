from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings
from app.security.auth import issue_scoped_token
from app.security.data_minimization import minimize_outbound_llm_payload
from app.security.rate_limit import rate_limiter


def test_sr18_and_sr09_production_config_rejects_memory_sqlite_and_dev_jwt():
    with pytest.raises(ValueError, match="GATEWAY_SIGNING_SECRET"):
        Settings(
            app_env="production",
            require_https=True,
            gateway_signing_secret="dev-only-change-me-32-bytes-minimum-secret-key",
        )

    with pytest.raises(ValueError, match="AUTH_ALLOW_LOCAL_DEV_JWT"):
        Settings(
            app_env="production",
            require_https=True,
            gateway_signing_secret="prod-strong-random-secret-key-32-chars-minimum",
            auth_allow_local_dev_jwt=True,
            redis_allow_memory_fallback=False,
            database_url="postgresql+asyncpg://u:p@db:5432/app",
            allowed_origins="https://uptoskill-ai-chatbot.vercel.app",
        )

    with pytest.raises(ValueError, match="REDIS_ALLOW_MEMORY_FALLBACK"):
        Settings(
            app_env="production",
            require_https=True,
            gateway_signing_secret="prod-strong-random-secret-key-32-chars-minimum",
            auth_allow_local_dev_jwt=False,
            redis_allow_memory_fallback=True,
            database_url="postgresql+asyncpg://u:p@db:5432/app",
            allowed_origins="https://uptoskill-ai-chatbot.vercel.app",
        )

    with pytest.raises(ValueError, match="SQLite"):
        Settings(
            app_env="production",
            require_https=True,
            gateway_signing_secret="prod-strong-random-secret-key-32-chars-minimum",
            auth_allow_local_dev_jwt=False,
            redis_allow_memory_fallback=False,
            database_url="sqlite+aiosqlite:///./bad.db",
            allowed_origins="https://uptoskill-ai-chatbot.vercel.app",
        )


def test_sr27_third_party_ai_data_minimization():
    q, ev, changed = minimize_outbound_llm_payload(
        user_query="My email is private@student.com phone 9876543210 PAN ABCDE1234F, check UptoSkills",
        evidence_texts=["Contact official info@uptoskills.com for support."],
    )
    assert changed is True
    assert "private@student.com" not in q
    assert "9876543210" not in q
    assert "ABCDE1234F" not in q
    assert "info@uptoskills.com" in ev[0]


@pytest.mark.asyncio
async def test_sr28_sr29_sr03_sr10_sr12_end_to_end(fastapi_app):
    rate_limiter.reset_for_tests()
    tok_student = issue_scoped_token(subject="stud-1", token_type="website_user", claims={"role": "student"})
    tok_student2 = issue_scoped_token(subject="stud-2", token_type="website_user", claims={"role": "student"})
    tok_intern = issue_scoped_token(subject="intern-1", token_type="website_user", claims={"role": "intern"})
    tok_admin = issue_scoped_token(subject="admin-9", token_type="website_user", claims={"role": "admin"})

    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # SR-28: Non-admin (student / intern) cannot create or delete KB docs -> 403
        for non_admin in (tok_student, tok_intern):
            r_deny = await client.post(
                "/api/ai/kb/documents",
                headers={"Authorization": f"Bearer {non_admin}"},
                json={
                    "title": "Unauthorized KB",
                    "source_url": "https://uptoskills.com/arena",
                    "content": "Attempted unauthorized KB modification by non-admin.",
                },
            )
            assert r_deny.status_code == 403

        # SR-28 + SR-29: Admin creates intern-scoped KB doc with provenance
        r_kb = await client.post(
            "/api/ai/kb/documents",
            headers={"Authorization": f"Bearer {tok_admin}"},
            json={
                "title": "Interns OS Secret Handbook",
                "source_url": "https://uptoskills.com/intern-with-uptoskills",
                "access_scope": "intern",
                "content": "Interns OS onboarding requires weekly sprint checkins with mentors.",
            },
        )
        assert r_kb.status_code == 201
        kb_id = r_kb.json()["id"]

        # SR-05 + SR-02: Public user does NOT retrieve intern-scoped KB chunk
        sess = (await client.post("/api/ai/session")).json()
        pub_chat = await client.post(
            "/api/ai/chat",
            headers={"X-Session-Token": sess["session_token"]},
            json={"assistant": "public", "messages": [{"role": "user", "content": "Tell me about Interns OS weekly sprint checkins"}]},
        )
        assert pub_chat.status_code == 200
        assert "weekly sprint checkins" not in pub_chat.json()["answer"].lower()

        # Intern retrieves intern-scoped KB chunk with verified provenance
        int_chat = await client.post(
            "/api/ai/chat",
            headers={"Authorization": f"Bearer {tok_intern}"},
            json={"assistant": "interns_os", "messages": [{"role": "user", "content": "Tell me about Interns OS weekly sprint checkins"}]},
        )
        assert int_chat.status_code == 200
        assert "weekly sprint checkins" in int_chat.json()["answer"].lower()
        assert int_chat.json()["citations"][0]["doc_id"] == kb_id

        # SR-03: Document upload IDOR check (stud-2 cannot read or delete stud-1's doc)
        up = await client.post(
            "/api/ai/documents/upload",
            headers={"Authorization": f"Bearer {tok_student}"},
            files={"file": ("my_notes.txt", b"Private student notes for exam prep", "text/plain")},
        )
        assert up.status_code == 201
        doc_id = up.json()["document_id"]
        assert (
            await client.get(f"/api/ai/documents/{doc_id}", headers={"Authorization": f"Bearer {tok_student2}"})
        ).status_code == 403
        assert (
            await client.delete(f"/api/ai/documents/{doc_id}", headers={"Authorization": f"Bearer {tok_student2}"})
        ).status_code == 403

        # SR-10: HttpOnly cookie session + mismatched X-CSRF-Token rejected 403, valid CSRF succeeds
        s_resp = await client.post("/api/ai/session")
        csrf_tok = s_resp.json()["csrf_token"]
        bad_csrf = await client.post(
            "/api/ai/chat",
            headers={"Origin": "https://uptoskill-ai-chatbot.vercel.app", "X-CSRF-Token": "wrong.token"},
            json={"assistant": "public", "messages": [{"role": "user", "content": "Cookie CSRF test"}]},
        )
        assert bad_csrf.status_code == 403

        good_csrf = await client.post(
            "/api/ai/chat",
            headers={"Origin": "https://uptoskill-ai-chatbot.vercel.app", "X-CSRF-Token": csrf_tok},
            json={"assistant": "public", "messages": [{"role": "user", "content": "Valid cookie CSRF chat"}]},
        )
        assert good_csrf.status_code == 200

        # SR-12: Duplicate identical prompt immediately rejected with 429
        dup_resp = await client.post(
            "/api/ai/chat",
            headers={"Origin": "https://uptoskill-ai-chatbot.vercel.app", "X-CSRF-Token": csrf_tok},
            json={"assistant": "public", "messages": [{"role": "user", "content": "Valid cookie CSRF chat"}]},
        )
        assert dup_resp.status_code == 429

        # Admin cleans up KB doc (non-admin delete fails 403)
        assert (
            await client.delete(f"/api/ai/kb/documents/{kb_id}", headers={"Authorization": f"Bearer {tok_intern}"})
        ).status_code == 403
        assert (
            await client.delete(f"/api/ai/kb/documents/{kb_id}", headers={"Authorization": f"Bearer {tok_admin}"})
        ).status_code == 204
