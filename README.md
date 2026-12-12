# UptoSkills AI — Enterprise Security Gateway & Client SDK

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Async-009688?logo=fastapi&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?logo=typescript&logoColor=white)
![OWASP LLM](https://img.shields.io/badge/OWASP-LLM%20%26%20API%20Top%2010-dc2626)
![Pytest](https://img.shields.io/badge/Pytest-100%2F100%20Passing-16a34a)
![Vitest](https://img.shields.io/badge/Vitest-6%2F6%20Passing-16a34a)
![Prompt Eval](https://img.shields.io/badge/Prompt%20Eval-28%2F28%20Recall%20%7C%200%25%20FPR-16a34a)
![Bandit](https://img.shields.io/badge/Bandit%20SAST-0%20High%2FMed-16a34a)

Production-grade, modular cybersecurity architecture built for **UptoSkills AI Chatbot & Voice Assistant** (`https://uptoskill-ai-chatbot.vercel.app/`).  
Enforces deterministic, real-time defense-in-depth across website authentication reuse, NIST/OWASP password policy & single-use reset, RBAC, IDOR/BOLA isolation, server-side RAG provenance, continuous prompt-injection defense, CSRF protection, AI quotas, PDF/voice guards, PII minimization, and GDPR/DPDP retention & DSAR compliance — without altering unrelated website UI components.

---

## Visual Architecture & Lifecycle Diagrams

### 1. Defense-in-Depth Enterprise Security Architecture
![UptoSkills AI Security Architecture](docs/images/uptoskills-security-architecture.png)

### 2. End-to-End Request, RAG, Upload & Voice Security Workflow
![UptoSkills AI Security Workflow](docs/images/uptoskills-ai-security-workflow.png)

### 3. Production Operations, Auth Lifecycle & Privacy Governance
![UptoSkills AI Production Ops and Privacy](docs/images/uptoskills-prod-ops-and-privacy.png)

*(Detailed Mermaid sequence and component diagrams are maintained in [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md), and the formal retention schedule in [`PRIVACY_AND_RETENTION_POLICY.md`](PRIVACY_AND_RETENTION_POLICY.md).)*

---

## P0 Security Controls & Enterprise Capabilities

| ID | Capability / Requirement | Modules | Enforced Real-Time Control |
|---|---|---|---|
| **SR-02** | **RBAC** | `security/rbac.py` | 5-role server-side `RBAC_MATRIX` (`public`, `user`/`student`, `intern`, `security_auditor`, `admin`) |
| **SR-03** | **Resource Ownership (IDOR/BOLA)** | `security/auth.py`, `api/conversations.py`, `api/documents.py` | Strict `verify_owner` enforcement (`403`) on chats, messages, uploaded files, and voice sessions |
| **SR-05** | **RAG Evidence Security** | `security/rag_retriever.py`, `api/ai_gateway.py`, `security_sdk/` | Strips/ignores client-supplied `evidence`; retrieves only server-stored, admin-approved KB chunks |
| **SR-09** | **Session & Auth Reuse** | `security/auth.py`, `api/ai_gateway.py`, `core/config.py` | Reuses `/api/auth/me` with Redis short-TTL cache, `HttpOnly; SameSite=Lax` cookies, immediate `jti` revocation, and blocks `AUTH_ALLOW_LOCAL_DEV_JWT=true` in prod |
| **SR-10** | **CSRF Protection** | `security/csrf_guard.py`, `app/main.py` | Trusted `Origin`/`Referer` check + constant-time signed `uts_csrf` / `X-CSRF-Token` double-submit validation + CORS allowlist |
| **SR-12** | **AI Resource Protection** | `security/rate_limit.py`, `security/abuse_guard.py` | Sliding-window RPM limits (`429`), duplicate-prompt throttling, max `3` concurrent requests/actor, daily global & per-user token budgets, and 5-strike 15m quarantine |
| **SR-18** | **Managed Production Storage** | `db/session.py`, `core/redis_client.py`, `core/config.py` | AsyncPG PostgreSQL pooling/SSL + TLS Redis (`rediss://`); production startup forbids SQLite & `REDIS_ALLOW_MEMORY_FALLBACK=true` |
| **SR-27** | **Third-Party AI Data Minimization** | `security/data_minimization.py`, `services/ai_gateway.py` | Scrubs emails, phones, PAN/Aadhaar, cards & tokens across multi-turn history before Gemini ↔ OpenAI failover |
| **SR-28** | **Knowledge Base Access** | `api/knowledge_base.py` | Admin-only KB CRUD (`kb:read`, `kb:write`, `kb:delete`); non-admins receive `403 Forbidden` |
| **SR-29** | **RAG Provenance** | `db/models.py`, `security/rag_retriever.py` | Verifies `doc_id`, `chunk_id`, `source_url`, `content_sha256`, `chunk_sha256`, and `created_by_admin` |
| **AUTH** | **Intern Auth, Password Policy & Reset** | `security/intern_auth.py`, `security/password_policy.py`, `api/auth_security.py` | Strict real Email verification (disposable/fake blocklist + DNS MX + active directory) + pattern-matched `USINT` Intern Code login (`^USINT20\d{2}(?!0{9})\d{9}$`), NIST SP 800-63B policy, `600k` PBKDF2-HMAC-SHA256 & 15m single-use reset tokens |
| **PRIV** | **Privacy, Retention & DSAR** | `security/retention.py`, `api/privacy.py` | 90d active / 7d soft-delete / 24h reset TTL purges, zero raw audio retention, plus user DSAR export & erasure (`/api/ai/privacy/my-data`) |
| **OPS** | **Continuous Prompt Eval & Live Verification** | `scripts/run_prompt_injection_eval.py`, `verify_managed_infra.py`, `verify_prod_deployment.py`, `verify_live_website_e2e.py` | 38-case adversarial/benign corpus (`28/28` attack recall, `0%` FPR) + nightly cron CI + PostgreSQL/Redis deep probes + E2E website check |

### Hardened Defense-in-Depth Controls
- **SQLi, Unicode & Prompt Defense (`input_guard.py`, `prompt_defense.py`)**: NFKC normalization, zero-width/bidi stripping, homoglyph folding, URL/comment-stripped SQLi/XSS blocking (`400` across multi-turn chat, URL query params, KB inputs & auth email), SSRF `https://` allowlisting, base64/URL/hex smuggling detection, and `<untrusted_evidence>` isolation.
- **Security Headers & Production HTTPS (`main.py`, `infra/nginx.conf`)**: Every HTTP response (including `400`/`403`/`500`) enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `CSP`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Cache-Control: no-store`, and `Strict-Transport-Security`; `REQUIRE_HTTPS=true` validates multi-hop `X-Forwarded-Proto`/`CF-Visitor` while allowing loopback `/api/ai/health` container probes.
- **Persistent Privacy-Safe Logging (`core/logging.py`, `docker-compose.yml`)**: Emits redacted JSON logs simultaneously to stdout and a rotating JSONL disk log (`LOG_FILE_PATH`, 10 MB × 10 files on the `security_logs` Docker volume) alongside PostgreSQL `security_events` persistence.
- **Strict Real-Email + Intern Code Authentication (`intern_auth.py`, `db/models.py`)**: Rejects fake/disposable domains (`mailinator.com`, `yopmail.com`, `example.com`, `.invalid`) and non-MX domains via live DNS MX verification (`400`), rejects unregistered emails (`401`), and accepts any active intern whose email + matching `USINT20xx` pattern Intern Code (`INTERN_CODE_REGEX=^USINT20\d{2}(?!0{9})\d{9}$`) verifies against its `600k` PBKDF2-HMAC-SHA256 hash; revocation or deactivation immediately invalidates active gateway tokens.
- **Password Policy & Single-Use Reset (`password_policy.py`)**: Enforces 12–128 chars, character complexity, >= 6 distinct chars, whitespace guards, l33tspeak breached-stem detection, current-password reuse rejection, `600k` PBKDF2-HMAC-SHA256 hashing, and immediate session-epoch revocation (`UserSessionEpoch`).

---

## RBAC Permission Matrix (`SR-02`)

| Role | `ai:public` | `ai:interns_os` | `conversations:own` | `documents:upload_own` | `voice:use` | `kb:read` | `kb:write` / `delete` | `security:read` |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| `public` | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| `user` / `student` | ✅ | ❌ | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| `intern` | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| `security_auditor` | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ✅ |
| `admin` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

---

## API Surface (`/api/ai`)

| Endpoint | Method | Auth / RBAC | Purpose |
|---|---|---|---|
| `/api/ai/status` | `GET` | Public | Live Gemini/OpenAI gateway readiness (zero keys exposed) |
| `/api/ai/health` | `GET` | Public | Fast DB + Redis readiness probe (`503` if degraded) |
| `/api/ai/health/deep` | `GET` | `security:read` (Admin/Auditor) | Deep PostgreSQL latency/SSL/dialect & Redis SET/GET/DEL telemetry |
| `/api/ai/session` | `POST` | Public or Auth Site Caller | Mints `HttpOnly` `uts_session` + signed `uts_csrf` (preserves authenticated callers) |
| `/api/ai/chat` | `POST` | Public / `ai:interns_os` | Multi-turn PII-minimized Gemini ↔ OpenAI chat with verified server RAG |
| `/api/ai/auth/login` | `POST` | Public (Rate Limited) | Strict login requiring active existing email + matching `USINT` Intern Code |
| `/api/ai/auth/interns` | `GET` / `POST` / `DELETE` | Admin + CSRF | Admin directory for verified intern emails & `USINT` codes (instant token revocation) |
| `/api/ai/auth/password/validate` | `POST` | Public (Rate Limited) | NIST/OWASP password policy strength & breach evaluation |
| `/api/ai/auth/password-reset/request` | `POST` | Public + CSRF + Rate Limited | Anti-enumeration single-use 15m HMAC reset token issuance |
| `/api/ai/auth/password-reset/confirm` | `POST` | Public + CSRF | Validates reset token, updates 600k PBKDF2 hash & revokes prior sessions |
| `/api/ai/privacy/policy` | `GET` | Public | Machine-readable data retention & privacy schedule |
| `/api/ai/privacy/my-data` | `GET` / `DELETE` | Authenticated Owner | GDPR/DPDP Subject Access Export (DSAR) & permanent self-erasure |
| `/api/ai/privacy/retention/enforce` | `POST` | `security:read` + CSRF | Executes (or dry-runs) automated TTL purges across aged tables |
| `/api/ai/conversations*` | `GET` / `DELETE` | Owner + CSRF | Owner-isolated conversation history & soft delete (`403` IDOR block) |
| `/api/ai/documents/*` | `POST` / `GET` / `DELETE` | `documents:upload_own` + Owner | Scanned `%PDF-`/`.txt`/`.md` uploads (blocks `/JavaScript`) |
| `/api/ai/kb/documents` | `GET` / `POST` / `DELETE` | `kb:read` / `kb:write` / `kb:delete` | Admin-only KB management with SHA-256 provenance |
| `/api/ai/voice/*` | `POST` / `WS` | `voice:use` + Mic Consent | 15m WebSocket JWTs, PCM16 validation & zero raw audio retention |
| `/api/ai/tokens/revoke` | `POST` | Token holder | Immediate Redis `jti` token revocation |
| `/api/ai/security/events`, `/metrics` | `GET` | `security:read` | Masked security event audit trail & Prometheus telemetry |

---

## Frontend Integration (`security_sdk/`)

Install/import `@uptoskills/ai-security-sdk` in the Vercel Vite/React frontend (`src/main.tsx`):

```ts
import { bootstrapUptoSkillsSecurity } from "@uptoskills/ai-security-sdk";

// Automatically routes /api/ai/* to the HTTPS security gateway, strips client RAG evidence,
// enforces HttpOnly cookies (credentials: "include"), and manages X-CSRF-Token headers.
export const securityHandle = await bootstrapUptoSkillsSecurity({
  gatewayBaseUrl: import.meta.env.VITE_AI_GATEWAY_URL,
  getAuthToken: () => null, // Prefer HttpOnly cookies; optionally return Bearer JWT if used
});
```

---

## Verification, Testing & Production Rollout

### 1. Run Full Backend Security Suite, Prompt-Injection Eval & Scanners
```powershell
cd security_backend
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe scripts\run_prompt_injection_eval.py --fail-below 1.0 --max-fpr 0.0
.\.venv\Scripts\ruff.exe check app tests scripts
.\.venv\Scripts\bandit.exe -r app -ll
.\.venv\Scripts\pip-audit.exe -r requirements.txt
```

### 2. Run Client SDK Tests, TypeScript Build & Audit
```powershell
cd security_sdk
npm install && npm test && npm run build && npm audit
```

### 3. Verify Managed PostgreSQL + Redis, Production Config & Website E2E
```powershell
cd security_backend
# Local smoke verification (ASGITransport + live Vercel frontend availability probe):
.\.venv\Scripts\python.exe scripts\verify_managed_infra.py
.\.venv\Scripts\python.exe scripts\verify_live_website_e2e.py --local-app

# Live production verification once deployed behind HTTPS with managed PostgreSQL & Redis:
.\.venv\Scripts\python.exe scripts\verify_managed_infra.py --strict-prod
.\.venv\Scripts\python.exe scripts\verify_prod_deployment.py --check-prod-config --gateway-url https://your-gateway.example.com
.\.venv\Scripts\python.exe scripts\verify_live_website_e2e.py --website-url https://uptoskill-ai-chatbot.vercel.app --gateway-url https://your-gateway.example.com
```

### 4. Production Docker Stack
```bash
cp .env.production.example .env.production
# Fill strong random secrets (GATEWAY_SIGNING_SECRET, FIELD_ENCRYPTION_KEY), managed POSTGRES/REDIS credentials,
# ALLOWED_ORIGINS=https://uptoskill-ai-chatbot.vercel.app, and server-side GEMINI_API_KEY / OPENAI_API_KEY
docker compose up --build -d
```

See [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md) and [`PRIVACY_AND_RETENTION_POLICY.md`](PRIVACY_AND_RETENTION_POLICY.md) for audited metrics, architecture proof, and remaining deployment steps.
