from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.security.auth import issue_scoped_token


@pytest.mark.asyncio
async def test_auth_reuse_and_cross_user_isolation(fastapi_app):
    tok_student = issue_scoped_token(subject="student-1", token_type="website_user", claims={"role": "student"})
    tok_user_a = issue_scoped_token(subject="intern-alice", token_type="website_user", claims={"role": "intern"})
    tok_user_b = issue_scoped_token(subject="intern-bob", token_type="website_user", claims={"role": "intern"})
    tok_admin = issue_scoped_token(subject="admin-1", token_type="website_user", claims={"role": "admin"})

    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Unauthenticated interns_os gateway access must fail 401
        unauth = await client.post(
            "/api/ai/chat",
            json={"assistant": "interns_os", "messages": [{"role": "user", "content": "My tasks?"}]},
        )
        assert unauth.status_code == 401

        # SR-02 RBAC: student role cannot access interns_os (403)
        student_denied = await client.post(
            "/api/ai/chat",
            headers={"Authorization": f"Bearer {tok_student}"},
            json={"assistant": "interns_os", "messages": [{"role": "user", "content": "Interns OS tasks"}]},
        )
        assert student_denied.status_code == 403

        # Alice (intern) creates authenticated conversation
        r_a = await client.post(
            "/api/ai/chat",
            headers={"Authorization": f"Bearer {tok_user_a}"},
            json={"assistant": "interns_os", "messages": [{"role": "user", "content": "Hello"}]},
        )
        assert r_a.status_code == 200
        conv_a = r_a.json()["conversation_id"]

        # Bob cannot read, post to, or delete Alice's conversation (403 Forbidden)
        assert (
            await client.get(
                f"/api/ai/conversations/{conv_a}/messages",
                headers={"Authorization": f"Bearer {tok_user_b}"},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/ai/chat",
                headers={"Authorization": f"Bearer {tok_user_b}"},
                json={"assistant": "interns_os", "conversation_id": conv_a, "messages": [{"role": "user", "content": "Leak"}]},
            )
        ).status_code == 403
        assert (
            await client.delete(
                f"/api/ai/conversations/{conv_a}",
                headers={"Authorization": f"Bearer {tok_user_b}"},
            )
        ).status_code == 403

        # Student role cannot read admin security event logs (403)
        assert (
            await client.get("/api/ai/security/events", headers={"Authorization": f"Bearer {tok_user_a}"})
        ).status_code == 403
        assert (
            await client.get("/api/ai/security/events", headers={"Authorization": f"Bearer {tok_admin}"})
        ).status_code == 200

        # Alice can delete her own conversation -> subsequent read returns 404
        assert (
            await client.delete(
                f"/api/ai/conversations/{conv_a}",
                headers={"Authorization": f"Bearer {tok_user_a}"},
            )
        ).status_code == 204
        assert (
            await client.get(
                f"/api/ai/conversations/{conv_a}/messages",
                headers={"Authorization": f"Bearer {tok_user_a}"},
            )
        ).status_code == 404
