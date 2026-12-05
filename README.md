# UptoSkills AI Chatbot & Voice Assistant — Enterprise Security Layer

Production-grade, modular cybersecurity layer designed to protect the UptoSkills AI Chatbot (`https://uptoskill-ai-chatbot.vercel.app/`) and its voice/document workflows without altering unrelated website UI or introducing redundant login flows.

## Defense-in-Depth Architecture

![UptoSkills AI Security Architecture](docs/images/uptoskills-security-architecture.png)

## End-to-End Request & Security Workflow

![UptoSkills AI Security Workflow](docs/images/uptoskills-ai-security-workflow.png)

## Repository Layout

```
security_backend/app/
├── core/
│   ├── config.py             # Production secret & HTTPS/CORS startup validation
│   ├── logging.py            # Privacy-aware JSON logging (PII, JWT & API key redaction)
│   └── metrics.py            # Prometheus security, auth, rate-limit & redaction counters
├── security/
│   ├── auth.py               # Reuses existing website auth (/api/auth/me), RBAC & ownership lock
│   ├── csrf_guard.py         # Origin/Referer CSRF enforcement for cookie-authenticated calls
│   ├── abuse_guard.py        # 5-strike temporary quarantine & JTI token revocation denylist
│   ├── input_guard.py        # NFKC/homoglyph normalization, XSS/SQLi detection & SSRF guard
│   ├── prompt_defense.py     # Prompt-injection, jailbreak, base64 smuggling & evidence isolation
│   ├── output_safety.py      # Redacts leaked keys/secrets, PII, internal paths & unsafe URLs
│   ├── rate_limit.py         # Redis + bounded-memory sliding-window rate limiter & token budget
│   ├── upload_guard.py       # Extension, MIME, %PDF- magic-byte, active-JS & traversal checks
│   └── voice_guard.py        # Explicit mic consent, 15m voice JWTs, PCM bounds & zero audio storage
├── api/
│   ├── ai_gateway.py         # Drop-in /api/ai/status, /api/ai/session & /api/ai/chat endpoints
│   ├── conversations.py      # Cross-user isolated conversation history & DPDP deletion
│   ├── documents.py          # Authenticated & scanned document upload (/api/ai/documents/upload)
│   ├── voice.py              # Secured voice token, turn & WebSocket (/api/ai/voice/*)
│   └── security_ops.py       # Admin-only /api/ai/security/events, /metrics, /tokens/revoke & /health
└── tests/                    # Automated security, red-team, isolation, upload & voice tests

security_sdk/                 # Lightweight TypeScript client wrapper for frontend integration
docs/images/                  # Standard Architecture & Workflow PNG + SVG diagrams
Dockerfile & docker-compose.yml & infra/nginx.conf
```

## Quick Start

```powershell
# Backend Security Gateway
cd security_backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v --cov=app
.\.venv\Scripts\python.exe -m ruff check app tests
.\.venv\Scripts\python.exe -m bandit -r app -ll
.\.venv\Scripts\pip-audit.exe -r requirements.txt
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8010

# Frontend Security SDK
cd ..\security_sdk
npm install && npm test && npm run build && npm audit
```

See [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md) for the complete security audit, test results, remaining risks, and deployment guide.
