# UptoSkills AI Security Gateway — Privacy & Data Retention Policy

**Effective Version:** `2026.12`  
**Scope:** `uptoskill-ai-chatbot.vercel.app` Security Gateway (`security_backend/` + `security_sdk/`)  
**Alignment:** GDPR (Articles 5, 17, 20), India DPDP Act 2023, OWASP LLM Top 10 (`SR-03`, `SR-18`, `SR-27`)

---

## 1. Data Minimization & Third-Party AI Privacy (`SR-27`)

- Before any prompt or RAG snippet leaves the gateway for **Google Gemini** or **OpenAI**, `data_minimization.py` automatically redacts sensitive user attributes (emails, phone numbers, payment cards, Indian PAN, and Aadhaar numbers).
- Server-side provider API keys are **never exposed** to browser clients.
- Voice WebSocket streams operate strictly in transient memory with **`RETAIN_RAW_AUDIO=false`** (raw microphone audio frames are never written to disk or database storage).

---

## 2. Cryptographic Protection & Isolation (`SR-03`, `SR-09`)

- Cross-user resource isolation is enforced on every chat, uploaded PDF, and voice session (`verify_owner`).
- Passwords validated/updated through the security gateway must comply with NIST SP 800-63B / OWASP ASVS (12–128 characters, complexity + breached-password checks) and are hashed with **PBKDF2-HMAC-SHA256 (`600,000` iterations + 16-byte CSPRNG salt)**.
- Password reset tokens are single-use, valid for **15 minutes**, stored strictly as **HMAC-SHA256 digests**, and immediately rotate user session epochs upon completion.

---

## 3. Enforced Data Retention Schedule

Automated enforcement is exposed via `app/security/retention.py` and `POST /api/ai/privacy/retention/enforce`:

| Data Category | Retention Window | Enforcement Behavior |
|---|---|---|
| Raw Voice Audio Frames | `0` seconds (none stored) | Transient WebSocket processing only (`RETAIN_RAW_AUDIO=false`) |
| Password Reset Tokens | `24` hours post-expiry | Hard-purged from `password_reset_tokens` |
| Active Conversations & PDFs | `90` days since last update | Automatically soft-deleted after `RETENTION_CONVERSATIONS_DAYS` |
| Soft-Deleted Conversations / Docs / KB | `7` days grace period | Hard-purged from PostgreSQL after `RETENTION_SOFT_DELETED_GRACE_DAYS` |
| Security Audit Events | `180` days | PII/JWT-masked logs purged after `RETENTION_SECURITY_EVENTS_DAYS` |
| Token Usage Ledger | `365` days | Quota & cost records purged after `RETENTION_USAGE_LEDGER_DAYS` |

---

## 4. User Privacy Rights (DSAR Export & Right-to-Erasure)

Authenticated users can exercise self-service privacy controls directly via owner-locked API endpoints:
- **Policy Manifest:** `GET /api/ai/privacy/policy`
- **Export My Data (DSAR JSON):** `GET /api/ai/privacy/my-data`
- **Erase My Data (Permanent Deletion):** `DELETE /api/ai/privacy/my-data`
