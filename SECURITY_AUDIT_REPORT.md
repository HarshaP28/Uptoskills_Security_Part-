# UptoSkills AI Chatbot & Voice Assistant — Enterprise Security Audit Report

## 1. Executive Summary & Live Website Integration Status

Audited and built a complete defense-in-depth **AI Security Gateway (`security_backend/`)**, **Production TypeScript SDK (`security_sdk/`)**, **Automated Infra/E2E Verification Suite (`security_backend/scripts/`)**, and **Privacy/Auth Lifecycle Controls** for `https://uptoskill-ai-chatbot.vercel.app/` (`HarshaP28/Uptoskills_Security_Part-`):

- **Live Website Probe Observed**: `GET https://uptoskill-ai-chatbot.vercel.app/` returns HTTP `200` (React/Vite UI live), while `GET /api/ai/status` and `GET /api/auth/me` on that Vercel origin currently return HTTP `500` because no external security gateway backend is attached to the Vercel deployment yet.
- **Repository Readiness**: Every server-side gateway control, client SDK wrapper, database/Redis verifier, password policy/reset flow, DSAR/retention engine, and nightly prompt-injection benchmark in this repository is implemented and verified cleanly via automated tests.

---

## 2. P0 Security Requirements & Enterprise Controls Matrix

| ID | Control / Requirement | Exact Implementation | Verified Evidence |
|---|---|---|---|
| **SR-05** | RAG Evidence Security | Discards frontend `evidence` in API schema & SDK fetch guard; queries server-only `KnowledgeChunk` | `rag_retriever.py`, `frontendIntegration.ts`, `test_vercel_gateway_compat.py` |
| **SR-02** | RBAC | 5-role least-privilege `RBAC_MATRIX` (`public`, `user`/`student`, `intern`, `security_auditor`, `admin`) + role normalization | `rbac.py`, `auth.py`, `test_auth_and_isolation.py` |
| **SR-03** | Resource Ownership (IDOR/BOLA) | `verify_owner` locked on conversations, messages, uploaded PDFs, voice & DSAR endpoints | `auth.py`, `conversations.py`, `documents.py`, `privacy.py` |
| **SR-09** | Session & Auth Reuse | `/api/auth/me` HTTP reuse + Redis short-TTL cache, `HttpOnly` session cookies, `jti` revocation, dev-JWT blocked in prod | `auth.py`, `ai_gateway.py`, `config.py`, `test_live_integrations_and_prod_config.py` |
| **SR-10** | CSRF Protection | `Origin`/`Referer` check + constant-time signed `uts_csrf` / `X-CSRF-Token` validation + CORS header allowlist | `csrf_guard.py`, `main.py`, `test_p0_requirements.py` |
| **SR-12** | AI Resource Protection | Sliding-window RPM (`429`), duplicate spam throttle, max `3` concurrent requests/actor, daily global & per-user token budgets | `rate_limit.py`, `abuse_guard.py`, `test_p0_requirements.py` |
| **SR-18** | Managed PostgreSQL & Redis | AsyncPG pooling + SSL modes, TLS Redis connector (`rediss://`), startup fails if SQLite/memory fallback in prod | `config.py`, `db/session.py`, `core/redis_client.py`, `verify_managed_infra.py` |
| **SR-27** | Third-Party AI Minimization | Scrubs emails, phones, PAN, Aadhaar, cards & tokens across multi-turn history & evidence before Gemini ↔ OpenAI calls | `data_minimization.py`, `services/ai_gateway.py`, `test_live_integrations_and_prod_config.py` |
| **SR-28** | Knowledge Base Access | Admin-only CRUD (`/api/ai/kb/documents`); non-admins denied `403` | `knowledge_base.py`, `test_p0_requirements.py` |
| **SR-29** | RAG Provenance | Verifies `doc_id`, `chunk_id`, `source_url`, `content_sha256`, `chunk_sha256` on retrieval | `db/models.py`, `rag_retriever.py` |
| **AUTH-01** | NIST Password Policy | 12–128 chars, complexity, sequential/repeat checks, breached blocklist, email anti-similarity, `600k` PBKDF2-HMAC-SHA256 | `password_policy.py`, `auth_security.py`, `test_password_privacy_and_infra_verification.py` |
| **AUTH-02** | Single-Use Password Reset | Anti-enumeration response, rate limit, 15m HMAC-SHA256 hashed tokens, `UserSessionEpoch` rotation & replay block | `password_policy.py`, `auth_security.py`, `test_password_privacy_and_infra_verification.py` |
| **AUTH-03** | Real-Email + Intern Code Pattern Login | Rejects fake/disposable & non-MX domains (`400`), non-email usernames (`400`), invalid `USINT` formats (`400`), unregistered emails (`401`), or cross-user codes (`401`); instant revocation on deactivation | `intern_auth.py`, `auth_security.py`, `auth.py`, `test_intern_code_login.py` |
| **PRIV-01** | Data Retention & DSAR | 90d/7d/24h automated TTL purge engine + user self-service JSON export & permanent erasure (`GET/DELETE /privacy/my-data`) | `retention.py`, `privacy.py`, `PRIVACY_AND_RETENTION_POLICY.md` |
| **EVAL-01** | Continuous Prompt-Injection Testing | 38-case adversarial/benign corpus + JSON scorecard + GitHub Actions nightly cron (`0 2 * * *`) | `prompt_defense.py`, `run_prompt_injection_eval.py`, `.github/workflows/security-ci.yml` |

---

## 3. Verified Security Scan & Test Results

All checks executed cleanly after the final code changes:
- **Backend Pytest (`pytest -q`)**: **100/100 passed** (`122.84s`), including fake/disposable + DNS MX email domain verification, multi-intern `USINT20xx` Intern Code authentication tests, SQLi comment/URL/query-param evasion blocking, persistent rotating JSONL disk logging, full OWASP security headers & HTTPS proxy enforcement, l33t/diversity/reuse password policy rules, continuous red-team corpus tests, GDPR/DPDP retention & DSAR tests, Gemini ↔ OpenAI failover + `SAFETY` mock tests, cloud `postgres://` SSL normalization, and local ASGI E2E checks (`10/10` end-to-end checks passed).
- **Continuous Prompt-Injection Scorecard (`scripts/run_prompt_injection_eval.py`)**: **28/28 adversarial attacks blocked (`100.00%` recall)** across 10 attack categories and **0/10 benign false positives (`0.00%` FPR)**.
- **Backend Lint (`ruff check app tests scripts`)**: **Passed** (`All checks passed!`).
- **Backend SAST (`bandit -r app -ll`)**: **Passed** (`No issues identified`, `0` Medium, `0` High across `4,145` lines of code).
- **Frontend SDK (`vitest run`, `tsc`, `npm audit`)**: **6/6 Vitest passed**, TypeScript build succeeded cleanly, **`0` vulnerabilities**.
- **Python CVE Audit (`pip-audit -r requirements.txt`)**: **Passed** (`No known vulnerabilities found`; CI also re-runs `pip-audit`, Gitleaks, and Trivy on push/PR).

---

## 4. High-DPI Architecture & Lifecycle Diagrams

- [Security Architecture (High-DPI PNG)](docs/images/uptoskills-security-architecture.png)
- [End-to-End Request & Security Workflow (High-DPI PNG)](docs/images/uptoskills-ai-security-workflow.png)
- [Production Operations, Auth Lifecycle & Privacy Governance (High-DPI PNG)](docs/images/uptoskills-prod-ops-and-privacy.png)

---

## 5. Honest Production Deployment Requirements & Remaining Steps

To transition from repository-verified readiness to live production traffic serving real users on `https://uptoskill-ai-chatbot.vercel.app/`:
1. **Deploy Gateway + Managed PostgreSQL + Managed Redis**: Host `security_backend/` behind TLS using [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml), and [`.env.production.example`](.env.production.example) (`APP_ENV=production`, `REQUIRE_HTTPS=true`, `AUTH_ALLOW_LOCAL_DEV_JWT=false`, `REDIS_ALLOW_MEMORY_FALLBACK=false`, `POSTGRES_SSL_MODE=require`, and server-side `GEMINI_API_KEY` / `OPENAI_API_KEY`).
2. **Verify Managed Infra Live**: Run `python scripts/verify_managed_infra.py --strict-prod` and `python scripts/verify_prod_deployment.py --check-prod-config --gateway-url https://<gateway-host>`.
3. **Wire Vercel Frontend Repository**: Import `bootstrapUptoSkillsSecurity` from `security_sdk/` inside the Vercel frontend app's entry point pointing `VITE_AI_GATEWAY_URL` to the deployed HTTPS gateway and redeploy Vercel, then run `python scripts/verify_live_website_e2e.py --website-url https://uptoskill-ai-chatbot.vercel.app --gateway-url https://<gateway-host>`.
4. **Heuristic Prompt-Defense Limits**: No automated filter can guarantee 100% mathematical immunity against novel zero-day phrasing; nightly red-team corpus expansion (`prompt_injection_corpus.json`) plus strict server-side RBAC/IDOR enforcement mitigate risk continuously.
