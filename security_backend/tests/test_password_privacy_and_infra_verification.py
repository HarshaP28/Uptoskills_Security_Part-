from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from app.db.models import Conversation, KnowledgeDocument, Message, SecurityEvent
from app.db.session import get_session_factory
from app.security.abuse_guard import abuse_store
from app.security.auth import issue_scoped_token
from app.security.password_policy import hash_password, validate_password_policy, verify_password
from app.security.retention import enforce_retention_policy
from scripts.verify_live_website_e2e import run_gateway_e2e
from scripts.verify_managed_infra import verify_infrastructure
from scripts.verify_prod_deployment import verify_deployment


def test_password_policy_and_pbkdf2_hashing():
    weak = validate_password_policy("uptoskills123", email_or_username="alice@uptoskills.com")
    assert weak.valid is False
    assert len(weak.violations) >= 3

    email_leak = validate_password_policy("Alice#Strong2026!", email_or_username="alice@uptoskills.com")
    assert email_leak.valid is False
    assert any("email" in v.lower() for v in email_leak.violations)

    strong = validate_password_policy("Nebula#Quantum94!", email_or_username="alice@uptoskills.com")
    assert strong.valid is True
    assert strong.score >= 85
    assert strong.violations == []

    encoded = hash_password("Nebula#Quantum94!")
    assert encoded.startswith("pbkdf2_sha256$600000$")
    assert verify_password("Nebula#Quantum94!", encoded) is True
    assert verify_password("WrongPassword94!", encoded) is False


@pytest.mark.asyncio
async def test_password_reset_flow_endpoints_single_use_and_policy(fastapi_app):
    abuse_store.reset_for_tests()
    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        v_res = await client.post(
            "/api/ai/auth/password/validate",
            json={"password": "weak"},
        )
        assert v_res.status_code == 200
        assert v_res.json()["valid"] is False

        req_r = await client.post(
            "/api/ai/auth/password-reset/request",
            json={"email": "reset-tester@uptoskills.com"},
        )
        assert req_r.status_code == 200
        rtok = req_r.json()["test_reset_token"]
        assert len(rtok) >= 20

        # Weak password rejected without consuming valid token? Wait—policy checked first!
        weak_confirm = await client.post(
            "/api/ai/auth/password-reset/confirm",
            json={"reset_token": rtok, "new_password": "password123"},
        )
        assert weak_confirm.status_code == 400

        ok_confirm = await client.post(
            "/api/ai/auth/password-reset/confirm",
            json={
                "reset_token": rtok,
                "new_password": "Harbor#Falcon88!",
                "email": "reset-tester@uptoskills.com",
            },
        )
        assert ok_confirm.status_code == 200
        assert ok_confirm.json()["status"] == "password_updated"

        # Single-use replay rejected
        replay = await client.post(
            "/api/ai/auth/password-reset/confirm",
            json={"reset_token": rtok, "new_password": "Harbor#Falcon99!"},
        )
        assert replay.status_code == 400


@pytest.mark.asyncio
async def test_privacy_policy_dsar_erasure_and_retention_enforcement(fastapi_app):
    abuse_store.reset_for_tests()
    student_tok = issue_scoped_token(subject="privacy-student-1", token_type="website_user", claims={"role": "student"})
    admin_tok = issue_scoped_token(subject="privacy-admin-1", token_type="website_user", claims={"role": "admin"})

    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        pol = await client.get("/api/ai/privacy/policy")
        assert pol.status_code == 200
        assert pol.json()["zero_raw_audio_retention"] is True

        # Student chats once, exports own data, then erases own data
        chat_r = await client.post(
            "/api/ai/chat",
            headers={"Authorization": f"Bearer {student_tok}"},
            json={"assistant": "public", "messages": [{"role": "user", "content": "Hello privacy test"}]},
        )
        assert chat_r.status_code == 200

        dsar_r = await client.get(
            "/api/ai/privacy/my-data",
            headers={"Authorization": f"Bearer {student_tok}"},
        )
        assert dsar_r.status_code == 200
        assert len(dsar_r.json()["conversations"]) >= 1

        # Student cannot run global retention cleanup (RBAC 403)
        denied_ret = await client.post(
            "/api/ai/privacy/retention/enforce",
            headers={"Authorization": f"Bearer {student_tok}"},
            json={"dry_run": True},
        )
        assert denied_ret.status_code == 403

        erase_r = await client.delete(
            "/api/ai/privacy/my-data",
            headers={"Authorization": f"Bearer {student_tok}"},
        )
        assert erase_r.status_code == 200
        assert erase_r.json()["conversations_deleted"] >= 1

        # Deep infra check requires admin/auditor
        deep_denied = await client.get(
            "/api/ai/health/deep",
            headers={"Authorization": f"Bearer {student_tok}"},
        )
        assert deep_denied.status_code == 403

        deep_ok = await client.get(
            "/api/ai/health/deep",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert deep_ok.status_code == 200
        assert deep_ok.json()["database"]["healthy"] is True

    # Verify aged soft-deleted conversation gets hard-purged by retention engine
    async with get_session_factory()() as db:
        old_dt = datetime.now(timezone.utc) - timedelta(days=30)
        old_conv = Conversation(
            owner_user_id="old-owner",
            assistant_mode="public",
            title="Expired Soft Delete",
            deleted_at=old_dt,
            created_at=old_dt,
            updated_at=old_dt,
        )
        db.add(old_conv)
        await db.flush()
        db.add(Message(conversation_id=old_conv.id, role="user", content="Old turn", created_at=old_dt))
        await db.commit()

        dry = await enforce_retention_policy(db, dry_run=True)
        assert dry["conversations_purged"] >= 1

        real = await enforce_retention_policy(db, dry_run=False)
        assert real["conversations_purged"] >= 1
        assert await db.get(Conversation, old_conv.id) is None
        await db.execute(delete(KnowledgeDocument).where(KnowledgeDocument.title == "cleanup-unused"))
        await db.execute(delete(SecurityEvent).where(SecurityEvent.actor_user_id == "privacy-student-1"))
        await db.commit()


@pytest.mark.asyncio
async def test_infra_deployment_and_e2e_verification_scripts():
    infra_ok, infra_report = await verify_infrastructure(strict_prod=False)
    assert infra_ok is True
    assert infra_report["postgres"]["ok"] is True

    deploy_ok, deploy_report = await verify_deployment(check_prod_config=False)
    assert deploy_ok is True
    assert deploy_report == {"checks": []}

    e2e_ok, e2e_results = await run_gateway_e2e(local_app=True)
    assert e2e_ok is True
    assert all(e2e_results.values())
