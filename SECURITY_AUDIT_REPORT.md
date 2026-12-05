# UptoSkills AI Chatbot & Voice Assistant — Security Audit Report

## 1. Executive Summary & Website Discovery

Inspected the deployed frontend at `https://uptoskill-ai-chatbot.vercel.app/` and the target GitHub repository `https://github.com/HarshaP28/Uptoskills_Security_Part-.git`:
- The live Vercel frontend bundle authenticates users via `/api/auth/me` (supporting `Authorization: Bearer <token>` and `credentials: "include"` HTTP-only cookies) and calls `/api/ai/status` and `/api/ai/chat` (including `assistant: "interns_os"` vs `"public"`).
- Because `HarshaP28/Uptoskills_Security_Part-` was initially empty and only compiled assets were hosted on Vercel, this branch implements a standalone, modular, drop-in **AI Security Gateway (`security_backend/`)** and **Client Security SDK (`security_sdk/`)** compatible with the existing website without altering unrelated UI components or adding a redundant login system.

## 2. P0 Security Requirements Matrix (`SR-02` – `SR-29`)

| ID | P0 Requirement | Exact Gap Fixed | Implementation & Verification |
|---|---|---|---|
| **SR-05** | RAG Evidence Security | Frontend could pass arbitrary `evidence` into `/api/ai/chat` | Ignored client `evidence`; enforced server-side retrieval from approved `KnowledgeChunk` DB (`rag_retriever.py`, `test_vercel_gateway_compat.py`) |
| **SR-02** | RBAC | No fine-grained matrix separating `public`, `student`/`user`, `intern`, `security_auditor`, `admin` | Added `RBAC_MATRIX` & `require_permission(...)` (`rbac.py`); `interns_os` restricted to `intern`/`admin` (`test_auth_and_isolation.py`) |
| **SR-03** | Resource Ownership (IDOR/BOLA) | Needed explicit IDOR coverage across conversations, uploaded docs & voice | `verify_owner` enforced on `/conversations/*`, `/documents/*`, `/voice/*` (`test_auth_and_isolation.py`, `test_p0_requirements.py`) |
| **SR-09** | Session Security | `localStorage` Bearer exposure risk; dev JWT flag unblocked in prod | Added `HttpOnly; SameSite=Lax` `uts_session` cookie (`ai_gateway.py`), blocked `AUTH_ALLOW_LOCAL_DEV_JWT=true` in prod (`config.py`), updated `security_sdk` |
| **SR-10** | CSRF Protection | Origin-only check without double-submit token | Added signed `uts_csrf` cookie + `X-CSRF-Token` constant-time validation (`csrf_guard.py`, `test_p0_requirements.py`) |
| **SR-12** | AI Resource Protection | Missing per-actor concurrency, duplicate spam & per-user token caps | Added `acquire_concurrency_slot`, `check_duplicate_prompt` (`429`), and `per_user_daily_token_quota` (`rate_limit.py`, `test_p0_requirements.py`) |
| **SR-18** | Production Storage | `abuse_guard.py` used in-memory dicts; SQLite/memory fallback allowed in prod | Backed `abuse_guard.py` with Redis; `config.py` rejects SQLite & memory fallback in `production` (`test_p0_requirements.py`) |
| **SR-27** | Third-Party AI Data | Outbound prompts sent to Gemini/OpenAI without PII/ID scrubber | Added `minimize_outbound_llm_payload` redacting emails, phones, PAN/Aadhaar, cards & tokens before LLM calls (`data_minimization.py`) |
| **SR-28** | Knowledge Base Access | No dedicated Admin-only KB CRUD endpoint | Added `/api/ai/kb/documents` gated by `kb:read`/`kb:write`/`kb:delete` (`knowledge_base.py`); non-admins receive `403` |
| **SR-29** | RAG Provenance | Chunks lacked SHA-256 integrity & verifiable source provenance | Added `KnowledgeDocument` & `KnowledgeChunk` with `doc_id`, `chunk_id`, `source_url`, `sha256` verified at retrieval (`rag_retriever.py`) |

## 3. Implemented Security Controls Overview

| Security Domain | Module | Implemented Controls |
|---|---|---|
| **Secrets & Env Safety** | `security_backend/app/core/config.py`, `.env.example`, `.gitignore` | Fails startup in `production` if `GATEWAY_SIGNING_SECRET` uses dev default, `REQUIRE_HTTPS=false`, or non-HTTPS CORS origin; excludes `.env`, `.venv`, `node_modules`, `*.db`. |
| **Auth Reuse & Cross-User Isolation** | `security_backend/app/security/auth.py`, `api/conversations.py` | Verifies existing website Bearer/cookie credentials via `/api/auth/me`; enforces auth (`401`) on `interns_os`, uploads & admin routes; enforces strict owner checks (`403`) on conversation read/write/delete. |
| **Input Validation, Unicode, SQLi, XSS & SSRF** | `security_backend/app/security/input_guard.py`, `db/models.py` | NFKC normalization, zero-width/bidi strip, Cyrillic homoglyph folding, length caps, `bleach` HTML stripping, SQLi/XSS blocking (`400`), parameterized SQLAlchemy ORM only, SSRF `https://` allowlist. |
| **CSRF, Token Revocation & Abuse Quarantine** | `security_backend/app/security/csrf_guard.py`, `abuse_guard.py`, `api/security_ops.py` | Cookie-auth `Origin`/`Referer` CSRF validation (`403`), server-side JWT `jti` revocation (`/api/ai/tokens/revoke`), and 5-strike temporary quarantine (`429` + `Retry-After`). |
| **Container & CI/CD DevSecOps** | `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `infra/nginx.conf`, `.github/workflows/security-ci.yml` | Non-root container (`appuser`), Nginx edge body/rate limits, Gitleaks secret scan, and Trivy HIGH/CRITICAL container image scan. |
| **Prompt Injection & Jailbreak Defense** | `security_backend/app/security/prompt_defense.py` | Deterministic detection of instruction override, system-prompt extraction, DAN/jailbreak mode, base64-smuggled injections, and `<untrusted_evidence>` delimiter spoofing. |
| **AI Output Safety & Data Filtering** | `security_backend/app/security/output_safety.py` | Strips XSS, redacts leaked OpenAI/Gemini/GitHub keys, JWTs, server paths, and private PII (preserving `info@uptoskills.com`), and removes non-allowlisted external URLs. |
| **Rate Limiting & Token Budget** | `security_backend/app/security/rate_limit.py` | Redis sliding-window rate limiter (with bounded dev fallback) returning `429` + `Retry-After`, plus `DAILY_TOKEN_BUDGET` tracking. |
| **Document Upload Security** | `security_backend/app/security/upload_guard.py`, `api/documents.py` | Path-traversal rejection, `.pdf`/`.txt`/`.md` allowlist, MIME match, `10 MB` cap, `%PDF-` magic-byte check, `/JavaScript` & `/OpenAction` PDF exploit blocking, and embedded injection scan. |
| **Voice Processing Security** | `security_backend/app/security/voice_guard.py`, `api/voice.py` | Explicit microphone consent gate (`400` if false), 15-min short-lived WebSocket JWTs, bounded 2-byte aligned PCM16 frames, zero raw audio persistence (`RETAIN_RAW_AUDIO=false`), and same prompt-defense pipeline. |
| **CORS, HTTPS, Headers & Errors** | `security_backend/app/main.py` | Strict CORS allowlist, `REQUIRE_HTTPS` enforcement + HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, strict `CSP`, safe `500` error handler leaking zero stack traces. |
| **Privacy Logging & Monitoring** | `security_backend/app/core/logging.py`, `api/security_ops.py` | JSON logs redact emails, Indian phone numbers, JWTs, Bearer tokens, and API keys; admin-only `/api/ai/security/events` & `/api/ai/metrics`. |

## 3. Verification & Scan Results

All checks executed cleanly after the final code edits:
- **Backend Pytest (`pytest -v --cov=app`)**: **34/34 passed** (`32.74s`, `79%` total coverage across `1,459` statements; `100%` on `rbac.py`, `output_safety.py`, `metrics.py`, `models.py`; `96%` on `data_minimization.py`, `voice_guard.py`).
- **Backend Lint (`ruff check app tests`)**: **Passed** (`All checks passed!`).
- **Backend SAST (`bandit -r app -ll`)**: **Passed** (`No issues identified`, `0` Medium, `0` High across `1,724` lines).
- **Python Dependency CVE Scan (`pip-audit -r requirements.txt`)**: **Passed** (`No known vulnerabilities found`).
- **Frontend SDK (`vitest run`, `tsc`, `npm audit`)**: **2/2 Vitest passed**, TypeScript build succeeded, **`0 vulnerabilities`**.

## 4. Architecture & Workflow Visual Diagrams

- [Security Architecture (PNG)](docs/images/uptoskills-security-architecture.png) / [SVG](docs/images/uptoskills-security-architecture.svg)
- [End-to-End Security Workflow (PNG)](docs/images/uptoskills-ai-security-workflow.png) / [SVG](docs/images/uptoskills-ai-security-workflow.svg)

## 4. Remaining Risks & Limitations

1. **External Website Auth Endpoint Availability**: `UPTOSKILLS_AUTH_ME_URL` (`https://uptoskill-ai-chatbot.vercel.app/api/auth/me`) must point to the live UptoSkills backend/auth origin; in production set `AUTH_ALLOW_LOCAL_DEV_JWT=false`.
2. **Distributed Redis & PostgreSQL in Production**: Local tests ran with SQLite and in-memory rate-limit fallback; production deployment must supply managed PostgreSQL (`asyncpg`) and Redis (`REDIS_ALLOW_MEMORY_FALLBACK=false`).
3. **External LLM / Voice Provider Keys**: No `GEMINI_API_KEY` or `OPENAI_API_KEY` was configured during local verification, so cloud LLM responses were verified via the local grounded fallback path.
4. **Heuristic Prompt-Injection Limits**: No system can guarantee 100% immunity against novel adversarial phrasing; deterministic guards should be paired with ongoing red-team regression updates and server-side RBAC.

## 5. Deployment Instructions

1. Configure environment variables from `.env.example` (`APP_ENV=production`, `REQUIRE_HTTPS=true`, 32+ char `GATEWAY_SIGNING_SECRET`, `FIELD_ENCRYPTION_KEY`, `DATABASE_URL`, `REDIS_URL`, `ALLOWED_ORIGINS=https://uptoskill-ai-chatbot.vercel.app`, and server-side `GEMINI_API_KEY` / `OPENAI_API_KEY`).
2. Start behind TLS reverse proxy (Nginx/Cloudflare/Render/Railway):
   `uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 2`
3. Integrate `security_sdk/src/secureAiClient.ts` into the Vercel frontend pointing `gatewayBaseUrl` to the deployed HTTPS gateway.
