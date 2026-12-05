# UptoSkills AI Chatbot & Voice Assistant — Security Audit Report

## 1. Executive Summary & Website Discovery

Inspected the deployed frontend at `https://uptoskill-ai-chatbot.vercel.app/` and the target GitHub repository `https://github.com/HarshaP28/Uptoskills_Security_Part-.git`:
- The live Vercel frontend bundle authenticates users via `/api/auth/me` (supporting `Authorization: Bearer <token>` and `credentials: "include"` HTTP-only cookies) and calls `/api/ai/status` and `/api/ai/chat` (including `assistant: "interns_os"` vs `"public"`).
- Because `HarshaP28/Uptoskills_Security_Part-` was initially empty and only compiled assets were hosted on Vercel, this branch implements a standalone, modular, drop-in **AI Security Gateway (`security_backend/`)** and **Client Security SDK (`security_sdk/`)** compatible with the existing website without altering unrelated UI components or adding a redundant login system.

## 2. Implemented Security Measures

| Security Domain | Module | Implemented Controls |
|---|---|---|
| **Secrets & Env Safety** | `security_backend/app/core/config.py`, `.env.example`, `.gitignore` | Fails startup in `production` if `GATEWAY_SIGNING_SECRET` uses dev default, `REQUIRE_HTTPS=false`, or non-HTTPS CORS origin; excludes `.env`, `.venv`, `node_modules`, `*.db`. |
| **Auth Reuse & Cross-User Isolation** | `security_backend/app/security/auth.py`, `api/conversations.py` | Verifies existing website Bearer/cookie credentials via `/api/auth/me`; enforces auth (`401`) on `interns_os`, uploads & admin routes; enforces strict owner checks (`403`) on conversation read/write/delete. |
| **Input Validation, SQLi, XSS & SSRF** | `security_backend/app/security/input_guard.py`, `db/models.py` | Length caps, null/control-char removal, `bleach` HTML stripping, SQLi/XSS pattern blocking (`400`), parameterized SQLAlchemy ORM only, SSRF `https://` allowlist & non-public/metadata IP blocking. |
| **Prompt Injection & Jailbreak Defense** | `security_backend/app/security/prompt_defense.py` | Deterministic detection of instruction override, system-prompt extraction, DAN/jailbreak mode, base64-smuggled injections, and `<untrusted_evidence>` delimiter spoofing. |
| **AI Output Safety & Data Filtering** | `security_backend/app/security/output_safety.py` | Strips XSS, redacts leaked OpenAI/Gemini/GitHub keys, JWTs, server paths, and private PII (preserving `info@uptoskills.com`), and removes non-allowlisted external URLs. |
| **Rate Limiting & Token Budget** | `security_backend/app/security/rate_limit.py` | Redis sliding-window rate limiter (with bounded dev fallback) returning `429` + `Retry-After`, plus `DAILY_TOKEN_BUDGET` tracking. |
| **Document Upload Security** | `security_backend/app/security/upload_guard.py`, `api/documents.py` | Path-traversal rejection, `.pdf`/`.txt`/`.md` allowlist, MIME match, `10 MB` cap, `%PDF-` magic-byte check, `/JavaScript` & `/OpenAction` PDF exploit blocking, and embedded injection scan. |
| **Voice Processing Security** | `security_backend/app/security/voice_guard.py`, `api/voice.py` | Explicit microphone consent gate (`400` if false), 15-min short-lived WebSocket JWTs, bounded 2-byte aligned PCM16 frames, zero raw audio persistence (`RETAIN_RAW_AUDIO=false`), and same prompt-defense pipeline. |
| **CORS, HTTPS, Headers & Errors** | `security_backend/app/main.py` | Strict CORS allowlist, `REQUIRE_HTTPS` enforcement + HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, strict `CSP`, safe `500` error handler leaking zero stack traces. |
| **Privacy Logging & Monitoring** | `security_backend/app/core/logging.py`, `api/security_ops.py` | JSON logs redact emails, Indian phone numbers, JWTs, Bearer tokens, and API keys; admin-only `/api/ai/security/events` & `/api/ai/metrics`. |

## 3. Verification & Scan Results

All checks executed cleanly after the final code edits:
- **Backend Pytest (`pytest -v --cov=app`)**: **29/29 passed** (`14.69s`, `79%` total coverage across `978` statements; `100%` on `output_safety.py`, `metrics.py`, `models.py`).
- **Backend Lint (`ruff check app tests`)**: **Passed** (`All checks passed!`).
- **Backend SAST (`bandit -r app -ll`)**: **Passed** (`No issues identified`, `0` Medium, `0` High across `1,579` lines).
- **Python Dependency CVE Scan (`pip-audit -r requirements.txt`)**: **Passed** (`No known vulnerabilities found`).
- **Frontend SDK (`vitest run`, `tsc`, `npm audit`)**: **2/2 Vitest passed**, TypeScript build succeeded, **`0 vulnerabilities`**.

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
