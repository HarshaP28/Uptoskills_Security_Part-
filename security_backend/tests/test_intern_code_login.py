from __future__ import annotations

from unittest.mock import patch

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from app.security.abuse_guard import abuse_store
from app.security.auth import issue_scoped_token
from app.security.intern_auth import (
    reset_mx_cache_for_tests,
    validate_email_username,
    validate_intern_code_format,
    verify_real_email_domain,
)
from app.security.rate_limit import rate_limiter

SAMPLE_INTERN_CODE = "USINT" + "2026150933842"
OTHER_INTERN_CODE = "USINT" + "2025884422110"
MISSING_INTERN_CODE = "USINT" + "2026777888999"
ZERO_SUFFIX_CODE = "USINT" + "2026000000000"


def test_strict_email_and_usint_intern_code_validators():
    ok_em, norm, _ = validate_email_username("Intern.User@UptoSkills.com")
    assert ok_em is True and norm == "intern.user@uptoskills.com"

    for bad_em in [
        "harsha",
        "admin123",
        " user@uptoskills.com",
        "bad@domain",
        "a' OR 1=1--@x.com",
        "fake@mailinator.com",
        "throwaway@yopmail.com",
        "dummy@example.com",
        "test@fake.invalid",
    ]:
        assert validate_email_username(bad_em)[0] is False

    assert validate_intern_code_format(SAMPLE_INTERN_CODE)[0] is True
    assert validate_intern_code_format(OTHER_INTERN_CODE)[0] is True
    for bad_ic in [
        "Password#1234!",
        "usint2026150933842",
        "USINT202615",
        "USINT2026150933842999",
        "USINT202615093384A",
        "USINT1999150933842",
        ZERO_SUFFIX_CODE,
        " USINT2026150933842",
    ]:
        assert validate_intern_code_format(bad_ic)[0] is False


@pytest.mark.asyncio
async def test_dns_mx_rejects_fake_domain_and_accepts_real_domain():
    reset_mx_cache_for_tests()

    async def fake_dns_get(self, url, params=None, **kwargs):
        domain = (params or {}).get("name", "")
        if domain == "uptoskills.com":
            return httpx.Response(
                200,
                json={"Status": 0, "Answer": [{"name": "uptoskills.com.", "type": 15, "data": "10 mx1.privateemail.com."}]},
            )
        return httpx.Response(200, json={"Status": 3})

    with patch("app.security.intern_auth.httpx.AsyncClient.get", new=fake_dns_get):
        ok_real, norm_real, _ = await verify_real_email_domain("Real.Intern@UptoSkills.com", force_dns=True)
        assert ok_real is True and norm_real == "real.intern@uptoskills.com"

        ok_fake, _, err_fake = await verify_real_email_domain("ghost@nonexistent-fake-xyz99.com", force_dns=True)
        assert ok_fake is False and "MX" in err_fake

    reset_mx_cache_for_tests()


@pytest.mark.asyncio
async def test_intern_login_requires_existing_email_and_matching_usint_code(fastapi_app):
    abuse_store.reset_for_tests()
    rate_limiter.reset_for_tests()
    admin_tok = issue_scoped_token(subject="admin-reg", token_type="website_user", claims={"role": "admin"})
    student_tok = issue_scoped_token(subject="stud-reg", token_type="website_user", claims={"role": "student"})

    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Non-admin cannot register intern accounts (403)
        r_forbid = await client.post(
            "/api/ai/auth/interns",
            headers={"Authorization": f"Bearer {student_tok}"},
            json={"email": "intern1@uptoskills.com", "intern_code": SAMPLE_INTERN_CODE},
        )
        assert r_forbid.status_code == 403

        # 2. Admin registers multiple different interns across cohorts/domains (pattern works generally)
        r_reg1 = await client.post(
            "/api/ai/auth/interns",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"email": "intern1@uptoskills.com", "intern_code": SAMPLE_INTERN_CODE, "role": "intern"},
        )
        assert r_reg1.status_code == 201

        r_reg2 = await client.post(
            "/api/ai/auth/interns",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"email": "alice.patel@gmail.com", "intern_code": OTHER_INTERN_CODE, "role": "intern"},
        )
        assert r_reg2.status_code == 201

        # 3. Reject non-email username and disposable/fake domains (400)
        r_bad_user = await client.post(
            "/api/ai/auth/login",
            json={"username": "intern1", "password": SAMPLE_INTERN_CODE},
        )
        assert r_bad_user.status_code == 400

        r_fake_email = await client.post(
            "/api/ai/auth/login",
            json={"username": "fake@mailinator.com", "password": SAMPLE_INTERN_CODE},
        )
        assert r_fake_email.status_code == 400

        # 4. Reject non-USINT password or all-zero placeholder suffix even when email exists (400)
        r_bad_pw = await client.post(
            "/api/ai/auth/login",
            json={"username": "intern1@uptoskills.com", "password": "RegularPassword#2026"},
        )
        assert r_bad_pw.status_code == 400

        r_zero_pw = await client.post(
            "/api/ai/auth/login",
            json={"username": "intern1@uptoskills.com", "password": ZERO_SUFFIX_CODE},
        )
        assert r_zero_pw.status_code == 400

        abuse_store.reset_for_tests()

        # 5. Reject unknown/non-existent email even with valid USINT code format (401)
        r_no_email = await client.post(
            "/api/ai/auth/login",
            json={"username": "notfound@uptoskills.com", "password": SAMPLE_INTERN_CODE},
        )
        assert r_no_email.status_code == 401

        # 6. Reject intern code belonging to another user OR non-existent code (401)
        r_cross = await client.post(
            "/api/ai/auth/login",
            json={"username": "intern1@uptoskills.com", "password": OTHER_INTERN_CODE},
        )
        assert r_cross.status_code == 401

        r_missing_code = await client.post(
            "/api/ai/auth/login",
            json={"username": "intern1@uptoskills.com", "password": MISSING_INTERN_CODE},
        )
        assert r_missing_code.status_code == 401

        abuse_store.reset_for_tests()

        # 7. Valid existing emails + their matching USINT intern codes succeed for multiple interns
        r_ok = await client.post(
            "/api/ai/auth/login",
            json={"username": "Intern1@UptoSkills.com", "password": SAMPLE_INTERN_CODE},
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["authenticated"] is True
        assert body["email"] == "intern1@uptoskills.com"
        assert body["role"] == "intern"
        access_tok = body["access_token"]

        r_ok2 = await client.post(
            "/api/ai/auth/login",
            json={"username": "alice.patel@gmail.com", "password": OTHER_INTERN_CODE},
        )
        assert r_ok2.status_code == 200
        tok2 = r_ok2.json()["access_token"]

        chat_ok = await client.post(
            "/api/ai/chat",
            headers={"Authorization": f"Bearer {access_tok}"},
            json={"assistant": "interns_os", "messages": [{"role": "user", "content": "Show my UptoSkills tasks"}]},
        )
        assert chat_ok.status_code == 200
        assert chat_ok.json()["success"] is True

        # Revoking second intern token immediately rejects further requests (401)
        r_rev = await client.post(
            "/api/ai/tokens/revoke",
            headers={"Authorization": f"Bearer {tok2}"},
        )
        assert r_rev.status_code == 200
        chat_revoked = await client.post(
            "/api/ai/chat",
            headers={"Authorization": f"Bearer {tok2}"},
            json={"assistant": "interns_os", "messages": [{"role": "user", "content": "Revoked check"}]},
        )
        assert chat_revoked.status_code == 401

        # 8. Deactivating the intern immediately blocks login AND existing access token (401)
        r_del = await client.delete(
            "/api/ai/auth/interns/intern1@uptoskills.com",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r_del.status_code == 200

        chat_after_deact = await client.post(
            "/api/ai/chat",
            headers={"Authorization": f"Bearer {access_tok}"},
            json={"assistant": "interns_os", "messages": [{"role": "user", "content": "Check again"}]},
        )
        assert chat_after_deact.status_code == 401

        login_after_deact = await client.post(
            "/api/ai/auth/login",
            json={"username": "intern1@uptoskills.com", "password": SAMPLE_INTERN_CODE},
        )
        assert login_after_deact.status_code == 401
    abuse_store.reset_for_tests()
    rate_limiter.reset_for_tests()
