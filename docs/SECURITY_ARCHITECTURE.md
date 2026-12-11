# UptoSkills AI Security Architecture & Sequence Flows

This document complements [`README.md`](../README.md), [`SECURITY_AUDIT_REPORT.md`](../SECURITY_AUDIT_REPORT.md), and [`PRIVACY_AND_RETENTION_POLICY.md`](../PRIVACY_AND_RETENTION_POLICY.md) with sequence flows for core security, auth lifecycle, and privacy governance.

## 1. Website Auth Reuse, CSRF & Server-Side RAG Flow (`SR-02`, `SR-03`, `SR-05`, `SR-09`, `SR-10`, `SR-27`, `SR-29`)

```mermaid
sequenceDiagram
    autonumber
    participant Browser as Vercel Frontend + security_sdk
    participant Edge as Nginx / FastAPI Middleware
    participant Auth as Auth & RBAC (/api/auth/me + Redis Cache)
    participant Guards as Unicode / Prompt / Abuse / Rate Guards
    participant KB as Server RAG Store (KnowledgeChunk)
    participant LLM as Gemini <-> OpenAI (Backend Keys Only)

    Browser->>Edge: POST /api/ai/chat (HttpOnly cookie + X-CSRF-Token or Bearer)
    Edge->>Edge: Enforce HTTPS, CORS, Cookie Origin & X-CSRF-Token (SR-10)
    Edge->>Auth: Verify session via /api/auth/me cache + JTI revocation check (SR-09)
    Auth->>Auth: Enforce 5-role RBAC matrix (e.g. intern/admin for interns_os) (SR-02)
    Auth->>Guards: Check 5-strike quarantine, dup prompt, concurrency & token quota (SR-12)
    Guards->>Guards: NFKC + homoglyph fold -> SQLi/XSS -> Prompt Defense (base64/url/hex/exfil)
    Guards->>KB: Discard client evidence; query approved server chunks + verify SHA-256 (SR-05, SR-29)
    KB->>LLM: Send PII-scrubbed multi-turn history & <untrusted_evidence> (SR-27)
    LLM-->>Guards: Raw model output (with automatic Gemini <-> OpenAI failover)
    Guards->>Guards: Output Safety Filter (strip XSS, redact keys/PII, check HTTPS links)
    Guards-->>Browser: Safe verified response + provenance citations
```

## 2. Password Policy, Single-Use Reset & Privacy DSAR Lifecycle

```mermaid
flowchart LR
    A["User Request"] -->|POST /auth/password/validate| PW["NIST 12-128 Char + Breach + PBKDF2 (600k)"]
    A -->|POST /auth/password-reset/request| RST["Anti-Enumeration + 15m HMAC-SHA256 Token"]
    RST -->|POST /auth/password-reset/confirm| EPOCH["Single-Use Mark + UserSessionEpoch Revoke"]
    A -->|GET / DELETE /privacy/my-data| DSAR["Owner-Locked DSAR Export & Permanent Erasure"]
    ADMIN["Admin / Scheduler"] -->|POST /privacy/retention/enforce| RET["90d Active / 7d Soft-Delete / 24h Token Purge"]
```

## 3. Admin Knowledge Governance & Upload Validation (`SR-28`, `SR-29`)

```mermaid
flowchart LR
    U["Authenticated User / Admin"] -->|Upload .pdf/.txt/.md| UG["Upload Guard (Traversal, MIME, %PDF-, No /JS, Injection Scan)"]
    ADM["Admin Only"] -->|POST/DELETE /api/ai/kb/documents| RBAC["RBAC: Admin Only (kb:write / kb:delete)"]
    UG --> OWN["Owner-Locked UploadedDocument (SR-03)"]
    RBAC --> KB["KnowledgeDocument + SHA-256 Chunks (SR-29)"]
```
