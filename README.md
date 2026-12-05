# UptoSkills AI — Enterprise Security Gateway & Client SDK

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Async-009688?logo=fastapi&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?logo=typescript&logoColor=white)
![OWASP LLM](https://img.shields.io/badge/OWASP-LLM%20%26%20API%20Security-dc2626)
![Pytest](https://img.shields.io/badge/Pytest-34%2F34%20Passing-16a34a)
![Vitest](https://img.shields.io/badge/Vitest-2%2F2%20Passing-16a34a)
![Bandit](https://img.shields.io/badge/Bandit%20SAST-0%20High%2FMed-16a34a)

Production-grade, modular cybersecurity layer built for **UptoSkills AI Chatbot & Voice Assistant** (`https://uptoskill-ai-chatbot.vercel.app/`).  
Enforces deterministic defense-in-depth across authentication reuse, RBAC, IDOR/BOLA isolation, server-side RAG provenance, prompt-injection/Unicode defense, CSRF protection, AI resource quotas, document upload scanning, real-time voice security, and privacy-preserving PII minimization—without modifying unrelated website UI components.

---

## Architecture & Security Workflow

### Defense-in-Depth Architecture
![UptoSkills AI Security Architecture](docs/images/uptoskills-security-architecture.png)

### End-to-End Request, RAG, Upload & Voice Security Workflow
![UptoSkills AI Security Workflow](docs/images/uptoskills-ai-security-workflow.png)

*(Vector originals are also versioned in [`docs/images/`](docs/images/uptoskills-security-architecture.svg) alongside detailed sequence diagrams in [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md).)*

---

## P0 Security Controls Matrix (`SR-02` – `SR-29`)

| ID | Requirement | Module | Enforced Control |
|---|---|---|---|
| **SR-02** | **RBAC** | `security/rbac.py` | Explicit server-side `RBAC_MATRIX` for `public`, `user`/`student`, `intern`, `security_auditor`, and `admin` |
| **SR-03** | **Resource Ownership (IDOR/BOLA)** | `security/auth.py`, `api/conversations.py`, `api/documents.py` | Strict `verify_owner` enforcement (`403`) on chats, messages, uploaded files, and voice sessions |
| **SR-05** | **RAG Evidence Security** | `security/rag_retriever.py`, `api/ai_gateway.py` | Discards untrusted client-supplied `evidence`; retrieves only server-stored, admin-approved KB chunks |
| **SR-09** | **Session Security** | `api/ai_gateway.py`, `core/config.py`, `security_sdk/` | `HttpOnly; SameSite=Lax` (`Secure` under HTTPS) cookies; blocks `AUTH_ALLOW_LOCAL_DEV_JWT=true` in production |
| **SR-10** | **CSRF Protection** | `security/csrf_guard.py` | Trusted `Origin`/`Referer` check + constant-time signed `uts_csrf` / `X-CSRF-Token` validation for cookie calls |
| **SR-12** | **AI Resource Protection** | `security/rate_limit.py` | Sliding-window RPM limits (`429`), duplicate-prompt spam throttling, max 3 concurrent requests/actor, daily global & per-user token quotas |
| **SR-18** | **Production Storage** | `security/abuse_guard.py`, `core/config.py` | Redis-backed quarantine & JTI revocation; production startup rejects `SQLite` and `REDIS_ALLOW_MEMORY_FALLBACK=true` |
| **SR-27** | **Third-Party AI Data Minimization** | `security/data_minimization.py` | Scrubs emails, phones, PAN/Aadhaar, cards, JWTs & API keys before calling Gemini/OpenAI |
| **SR-28** | **Knowledge Base Access** | `api/knowledge_base.py` | Admin-only KB CRUD (`kb:read`, `kb:write`, `kb:delete`); non-admins receive `403 Forbidden` |
| **SR-29** | **RAG Provenance** | `db/models.py`, `security/rag_retriever.py` | Stores & verifies `doc_id`, `chunk_id`, `source_url`, `content_sha256`, `chunk_sha256`, and `created_by_admin` |

### Additional Defense-in-Depth Layers
- **Unicode & Prompt Defense (`input_guard.py`, `prompt_defense.py`)**: NFKC normalization, invisible zero-width/bidi stripping, homoglyph folding, SQLi/XSS rejection (`400`), SSRF `https://` allowlisting (`169.254.169.254` / private IP blocking), base64 smuggling detection, and `<untrusted_evidence>` delimiter isolation.
- **Output Safety & Privacy Logging (`output_safety.py`, `core/logging.py`)**: Redacts leaked keys, JWTs, server paths, and private PII from AI responses and JSON logs; strips unverified URLs.
- **Document & Voice Guards (`upload_guard.py`, `voice_guard.py`)**: Validates `.pdf`/`.txt`/`.md`, MIME, `%PDF-` magic header, blocks `/JavaScript` / `/OpenAction` PDF exploits, enforces mic consent, 15-min WebSocket JWTs, PCM16 frame bounds, and zero raw audio retention (`RETAIN_RAW_AUDIO=false`).
- **5-Strike Abuse Quarantine & JTI Revocation (`abuse_guard.py`)**: Auto-blocks repeated offenders for 15 minutes (`429`) and revokes tokens immediately via `POST /api/ai/tokens/revoke`.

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
| `/api/ai/status` | `GET` | Public | Server-side LLM gateway readiness (exposes zero keys) |
| `/api/ai/session` | `POST` | Public (Rate Limited) | Issues `HttpOnly` `uts_session` cookie + signed `uts_csrf` token |
| `/api/ai/chat` | `POST` | Public / `ai:interns_os` | Drop-in Vercel-compatible secured chat with server-side RAG provenance |
| `/api/ai/conversations` | `GET` | Owner | Lists caller-owned conversations only |
| `/api/ai/conversations/{id}/messages` | `GET` | Owner (`403` IDOR) | Retrieves owner-verified messages |
| `/api/ai/conversations/{id}` | `DELETE` | Owner + CSRF | Soft-deletes caller's conversation |
| `/api/ai/documents/upload`, `GET`, `DELETE` | `POST`/`GET`/`DELETE` | `documents:upload_own` + Owner | Scanned `.pdf`/`.txt`/`.md` upload & owner-isolated access |
| `/api/ai/kb/documents` | `GET`/`POST`/`DELETE` | `kb:read` / `kb:write` / `kb:delete` | Admin-only Knowledge Base governance with SHA-256 provenance |
| `/api/ai/voice/token`, `/turn`, `/ws/{id}` | `POST` / `WS` | `voice:use` + Consent | Short-lived voice tokens, PCM16 validation & zero raw audio retention |
| `/api/ai/tokens/revoke` | `POST` | Token holder | Immediate server-side JWT `jti` revocation |
| `/api/ai/security/events`, `/metrics` | `GET` | `security:read` | Admin/auditor security event trail & Prometheus metrics |
| `/api/ai/health` | `GET` | Public | Liveness & database connectivity probe |

---

## Repository Structure

```text
├── .github/workflows/security-ci.yml   # Ruff, Pytest, Bandit, pip-audit, Vitest, Gitleaks & Trivy CI
├── Dockerfile & .dockerignore          # Non-root Python 3.12 multi-stage container build
├── docker-compose.yml                  # PostgreSQL 16 + Redis 7 + Security Gateway + Nginx edge
├── infra/nginx.conf                    # Reverse proxy, security headers, 11MB body cap & edge rate limit
├── docs/
│   ├── SECURITY_ARCHITECTURE.md        # Sequence diagrams & threat-control deep dive
│   └── images/                         # Architecture & Security Workflow PNG + SVG diagrams
├── security_backend/                   # Modular FastAPI Security Gateway & 34 automated security tests
├── security_sdk/                       # Lightweight TypeScript client SDK & Vitest tests
├── .env.example                        # Safe configuration template (never commit real secrets)
├── README.md
└── SECURITY_AUDIT_REPORT.md            # Evidence-based audit report, test results & deployment guide
```

---

## Local Verification & Deployment

### 1. Run Backend Security Suite & Scanners
```powershell
cd security_backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v --cov=app
.\.venv\Scripts\python.exe -m ruff check app tests
.\.venv\Scripts\python.exe -m bandit -r app -ll
.\.venv\Scripts\pip-audit.exe -r requirements.txt
```

### 2. Run Client Security SDK Tests & Audit
```powershell
cd security_sdk
npm install
npm test
npm run build
npm audit
```

### 3. Production Container Stack
```bash
cp .env.example .env
# Set APP_ENV=production, REQUIRE_HTTPS=true, strong 32+ char GATEWAY_SIGNING_SECRET,
# AUTH_ALLOW_LOCAL_DEV_JWT=false, REDIS_ALLOW_MEMORY_FALLBACK=false, PostgreSQL/Redis URLs,
# and server-side GEMINI_API_KEY / OPENAI_API_KEY
docker compose up --build -d
```

See [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md) for verified scan metrics, remaining risks, and rollout instructions.
