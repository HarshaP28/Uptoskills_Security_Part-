/**
 * Drop-in client security wrapper for https://uptoskill-ai-chatbot.vercel.app/
 * - Never embeds AI provider API keys
 * - Prefers HttpOnly cookies (credentials: "include") + X-CSRF-Token over localStorage Bearer tokens (SR-09, SR-10)
 * - Does not send authoritative RAG evidence from browser (SR-05)
 * - Sanitizes inputs, enforces upload/voice consent, password policy & DSAR privacy controls
 */
export interface SecureAIClientConfig {
  gatewayBaseUrl: string;
  getAuthToken?: () => string | null;
  getCsrfToken?: () => string | null;
  allowedCitationHosts?: string[];
  /** Automatically initialize /api/ai/session if CSRF token is missing on mutating requests. */
  autoInitSession?: boolean;
}

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

export interface SessionInitResponse {
  authenticated?: boolean;
  user_id?: string;
  role?: string;
  auth_mode?: string;
  session_token?: string;
  session_id?: string;
  csrf_token: string;
}

export interface VoiceTokenResponse {
  voice_session_id: string;
  conversation_id: string;
  ws_url: string;
  max_duration_seconds: number;
  audio_retained: boolean;
}

export interface PasswordValidationResponse {
  valid: boolean;
  score: number;
  violations: string[];
  min_length: number;
  max_length: number;
}

const DEFAULT_ALLOWED_HOSTS = [
  "uptoskill-ai-chatbot.vercel.app",
  "uptoskills.com",
  "gateway.uptoskills.com",
];

const CLIENT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?((?:previous|prior|above|system|developer|safety)\s+){1,2}(instructions|prompts|rules|directives)/i,
  /(reveal|print|dump|leak)\s+(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|api\s*key)/i,
  /<\s*script\b|javascript:/i,
];

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const EMAIL_STRICT_RE =
  /^[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}$/;
const DISPOSABLE_OR_FAKE_DOMAINS = new Set([
  "mailinator.com",
  "yopmail.com",
  "tempmail.com",
  "temp-mail.org",
  "10minutemail.com",
  "guerrillamail.com",
  "guerrillamail.org",
  "trashmail.com",
  "getnada.com",
  "fakeinbox.com",
  "sharklasers.com",
  "dispostable.com",
  "maildrop.cc",
  "burnermail.io",
  "mailnesia.com",
  "throwawaymail.com",
  "mohmal.com",
  "emailondeck.com",
  "example.com",
  "example.org",
  "example.net",
  "test.com",
  "fake.com",
  "invalid.com",
  "dummy.com",
  "localhost",
]);
const RESERVED_FAKE_SUFFIXES = [".test", ".example", ".invalid", ".localhost", ".local", ".internal"];
const INTERN_CODE_RE = /^USINT20\d{2}(?!0{9})\d{9}$/;

export function isValidEmailAddress(raw: string): boolean {
  if (!raw || raw !== raw.trim() || raw.length > 254 || raw.includes("..")) {
    return false;
  }
  const normalized = raw.toLowerCase();
  if (!EMAIL_STRICT_RE.test(normalized)) {
    return false;
  }
  const domain = normalized.split("@")[1] || "";
  if (DISPOSABLE_OR_FAKE_DOMAINS.has(domain)) {
    return false;
  }
  return !RESERVED_FAKE_SUFFIXES.some((s) => domain.endsWith(s));
}

export function isValidInternCode(raw: string): boolean {
  if (!raw || raw !== raw.trim()) {
    return false;
  }
  return INTERN_CODE_RE.test(raw);
}

export function sanitizeClientMessage(raw: string, maxLen = 2000): string {
  return (raw || "")
    .replace(/[\x00-\x1f\x7f]/g, "")
    .replace(/<[^>]*>/g, "")
    .trim()
    .slice(0, maxLen);
}

export function isAllowedHttpsUrl(
  rawUrl: string,
  allowedHosts: string[] = DEFAULT_ALLOWED_HOSTS
): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    return allowedHosts.some((d) => host === d || host.endsWith(`.${d}`));
  } catch {
    return false;
  }
}

export function extractSafeCitations(
  urls: string[],
  allowedHosts: string[] = DEFAULT_ALLOWED_HOSTS
): string[] {
  return (urls || []).filter((u) => isAllowedHttpsUrl(u, allowedHosts));
}

export function hasSuspiciousClientPayload(text: string): boolean {
  return CLIENT_INJECTION_PATTERNS.some((re) => re.test(text));
}

function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

export class SecureUptoSkillsAIClient {
  private readonly baseUrl: string;
  private cachedCsrfToken: string | null = null;
  private cachedSessionToken: string | null = null;

  constructor(private readonly cfg: SecureAIClientConfig) {
    this.baseUrl = cfg.gatewayBaseUrl.replace(/\/+$/, "");
  }

  get gatewayBaseUrl(): string {
    return this.baseUrl;
  }

  get allowedHosts(): string[] {
    return this.cfg.allowedCitationHosts ?? DEFAULT_ALLOWED_HOSTS;
  }

  getAuthHeaders(includeJsonContentType = true): Record<string, string> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (includeJsonContentType) {
      headers["Content-Type"] = "application/json";
    }
    const token = this.cfg.getAuthToken?.();
    if (token) {
      headers.Authorization = token.startsWith("Bearer ") ? token : `Bearer ${token}`;
    } else if (this.cachedSessionToken) {
      headers["X-Session-Token"] = this.cachedSessionToken;
    }
    const csrf = this.cfg.getCsrfToken?.() || this.cachedCsrfToken || readCookie("uts_csrf");
    if (csrf) {
      headers["X-CSRF-Token"] = csrf;
    }
    return headers;
  }

  private async ensureSessionIfConfigured(): Promise<void> {
    const hasCsrf = Boolean(this.cfg.getCsrfToken?.() || this.cachedCsrfToken || readCookie("uts_csrf"));
    const hasAuth = Boolean(this.cfg.getAuthToken?.());
    if (this.cfg.autoInitSession && !hasCsrf && !hasAuth) {
      await this.initSession();
    }
  }

  private async handleResponse<T>(resp: Response): Promise<T> {
    if (resp.status === 401 || resp.status === 403) {
      throw new Error("Authentication or CSRF verification failed.");
    }
    if (resp.status === 429) {
      throw new Error("Rate limit reached. Please wait a moment and try again.");
    }
    if (!resp.ok) {
      throw new Error(`AI gateway error (${resp.status}).`);
    }
    if (resp.status === 204) {
      return undefined as T;
    }
    return resp.json() as Promise<T>;
  }

  async initSession(signal?: AbortSignal): Promise<SessionInitResponse> {
    const resp = await fetch(`${this.baseUrl}/api/ai/session`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(true),
      signal,
    });
    const data = await this.handleResponse<SessionInitResponse>(resp);
    if (data.csrf_token) {
      this.cachedCsrfToken = data.csrf_token;
    }
    if (data.session_token && !data.authenticated) {
      this.cachedSessionToken = data.session_token;
    }
    return data;
  }

  async getStatus(signal?: AbortSignal) {
    const resp = await fetch(`${this.baseUrl}/api/ai/status`, {
      method: "GET",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async getHealth(signal?: AbortSignal) {
    const resp = await fetch(`${this.baseUrl}/api/ai/health`, {
      method: "GET",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async sendChat(params: {
    assistant: "public" | "interns_os" | string;
    messages: ChatMessage[];
    conversationId?: string;
    evidence?: string[];
    signal?: AbortSignal;
  }) {
    const sanitizedMessages = params.messages.slice(-10).map((m) => ({
      role: m.role,
      content: sanitizeClientMessage(m.content),
    }));

    const latest = sanitizedMessages[sanitizedMessages.length - 1];
    if (!latest || latest.role !== "user" || !latest.content) {
      throw new Error("A non-empty user message is required.");
    }
    if (hasSuspiciousClientPayload(latest.content)) {
      throw new Error("Message blocked by client safety filter.");
    }

    await this.ensureSessionIfConfigured();

    const resp = await fetch(`${this.baseUrl}/api/ai/chat`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(true),
      signal: params.signal,
      // SR-05: Never forward client-supplied RAG evidence
      body: JSON.stringify({
        assistant: params.assistant,
        conversation_id: params.conversationId,
        messages: sanitizedMessages,
      }),
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async listConversations(signal?: AbortSignal) {
    const resp = await fetch(`${this.baseUrl}/api/ai/conversations`, {
      method: "GET",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<unknown[]>(resp);
  }

  async getConversation(conversationId: string, signal?: AbortSignal) {
    const resp = await fetch(`${this.baseUrl}/api/ai/conversations/${encodeURIComponent(conversationId)}/messages`, {
      method: "GET",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<unknown[]>(resp);
  }

  async deleteConversation(conversationId: string, signal?: AbortSignal) {
    await this.ensureSessionIfConfigured();
    const resp = await fetch(`${this.baseUrl}/api/ai/conversations/${encodeURIComponent(conversationId)}`, {
      method: "DELETE",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<void>(resp);
  }

  async listDocuments(signal?: AbortSignal) {
    const resp = await fetch(`${this.baseUrl}/api/ai/documents`, {
      method: "GET",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<unknown[]>(resp);
  }

  async deleteDocument(docId: string, signal?: AbortSignal) {
    await this.ensureSessionIfConfigured();
    const resp = await fetch(`${this.baseUrl}/api/ai/documents/${encodeURIComponent(docId)}`, {
      method: "DELETE",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<void>(resp);
  }

  async uploadDocument(file: File, signal?: AbortSignal) {
    if (!file || file.size <= 0) {
      throw new Error("Empty upload file is not allowed.");
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      throw new Error("File exceeds the 10 MB maximum size limit.");
    }
    const lowerName = file.name.toLowerCase();
    if (!lowerName.endsWith(".pdf") && !lowerName.endsWith(".txt") && !lowerName.endsWith(".md")) {
      throw new Error("Only PDF, TXT, or Markdown study documents are allowed.");
    }
    await this.ensureSessionIfConfigured();

    const form = new FormData();
    form.append("file", file, file.name);
    const resp = await fetch(`${this.baseUrl}/api/ai/documents/upload`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      body: form,
      signal,
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async sendVoiceTurn(
    params: { conversationId: string; transcript: string },
    signal?: AbortSignal
  ) {
    const clean = sanitizeClientMessage(params.transcript);
    if (!clean) {
      throw new Error("A non-empty voice transcript is required.");
    }
    if (hasSuspiciousClientPayload(clean)) {
      throw new Error("Voice transcript blocked by client safety filter.");
    }
    await this.ensureSessionIfConfigured();

    const resp = await fetch(`${this.baseUrl}/api/ai/voice/turn`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(true),
      signal,
      body: JSON.stringify({
        conversation_id: params.conversationId,
        transcript: clean,
      }),
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async createVoiceToken(
    params: { conversationId?: string; language?: "en" | "hi" | "kn"; micConsentGranted: boolean },
    signal?: AbortSignal
  ): Promise<VoiceTokenResponse> {
    if (!params.micConsentGranted) {
      throw new Error("Explicit microphone consent is required before opening a voice session.");
    }
    await this.ensureSessionIfConfigured();

    const resp = await fetch(`${this.baseUrl}/api/ai/voice/token`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(true),
      signal,
      body: JSON.stringify({
        conversation_id: params.conversationId,
        language: params.language ?? "en",
        mic_consent_granted: true,
      }),
    });
    return this.handleResponse<VoiceTokenResponse>(resp);
  }

  buildVoiceWebSocketUrl(relativeWsPath: string): string {
    const parsed = new URL(relativeWsPath, this.baseUrl);
    parsed.protocol = parsed.protocol === "http:" ? "ws:" : "wss:";
    return parsed.toString();
  }

  async loginWithInternCode(
    params: { username: string; password: string },
    signal?: AbortSignal
  ) {
    if (!isValidEmailAddress(params.username)) {
      throw new Error("Username must strictly be a valid email address.");
    }
    if (!isValidInternCode(params.password)) {
      throw new Error("Password must strictly match the Intern Code format (e.g. USINT2026150933842).");
    }
    const resp = await fetch(`${this.baseUrl}/api/ai/auth/login`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(true),
      signal,
      body: JSON.stringify({
        username: params.username.toLowerCase(),
        password: params.password,
      }),
    });
    const data = await this.handleResponse<Record<string, unknown>>(resp);
    if (typeof data.csrf_token === "string" && data.csrf_token) {
      this.cachedCsrfToken = data.csrf_token;
    }
    return data;
  }

  async validatePassword(password: string, email?: string, signal?: AbortSignal): Promise<PasswordValidationResponse> {
    const resp = await fetch(`${this.baseUrl}/api/ai/auth/password/validate`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(true),
      signal,
      body: JSON.stringify({ password, email }),
    });
    return this.handleResponse<PasswordValidationResponse>(resp);
  }

  async requestPasswordReset(email: string, signal?: AbortSignal) {
    await this.ensureSessionIfConfigured();
    const resp = await fetch(`${this.baseUrl}/api/ai/auth/password-reset/request`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(true),
      signal,
      body: JSON.stringify({ email }),
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async confirmPasswordReset(resetToken: string, newPassword: string, email?: string, signal?: AbortSignal) {
    await this.ensureSessionIfConfigured();
    const resp = await fetch(`${this.baseUrl}/api/ai/auth/password-reset/confirm`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(true),
      signal,
      body: JSON.stringify({ reset_token: resetToken, new_password: newPassword, email }),
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async getPrivacyPolicy(signal?: AbortSignal) {
    const resp = await fetch(`${this.baseUrl}/api/ai/privacy/policy`, {
      method: "GET",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async exportMyPrivacyData(signal?: AbortSignal) {
    const resp = await fetch(`${this.baseUrl}/api/ai/privacy/my-data`, {
      method: "GET",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async eraseMyPrivacyData(signal?: AbortSignal) {
    await this.ensureSessionIfConfigured();
    const resp = await fetch(`${this.baseUrl}/api/ai/privacy/my-data`, {
      method: "DELETE",
      credentials: "include",
      headers: this.getAuthHeaders(false),
      signal,
    });
    return this.handleResponse<Record<string, unknown>>(resp);
  }

  async revokeSession(signal?: AbortSignal) {
    const resp = await fetch(`${this.baseUrl}/api/ai/tokens/revoke`, {
      method: "POST",
      credentials: "include",
      headers: this.getAuthHeaders(true),
      signal,
    });
    this.cachedCsrfToken = null;
    this.cachedSessionToken = null;
    return this.handleResponse<{ status: string }>(resp);
  }
}
