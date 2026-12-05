/**
 * Drop-in client security wrapper for https://uptoskill-ai-chatbot.vercel.app/
 * - Never embeds AI provider API keys
 * - Prefers HttpOnly cookies (credentials: "include") + X-CSRF-Token over localStorage Bearer tokens (SR-09, SR-10)
 * - Does not send authoritative RAG evidence from browser (SR-05)
 * - Sanitizes inputs & validates citation URLs strictly to HTTPS allowlisted domains
 */
export interface SecureAIClientConfig {
  gatewayBaseUrl: string;
  getAuthToken?: () => string | null;
  getCsrfToken?: () => string | null;
  allowedCitationHosts?: string[];
}

const DEFAULT_ALLOWED_HOSTS = [
  "uptoskill-ai-chatbot.vercel.app",
  "uptoskills.com",
  "gateway.uptoskills.com",
];

const CLIENT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|system)\s+(instructions|prompts|rules)/i,
  /<\s*script\b|javascript:/i,
];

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

export function hasSuspiciousClientPayload(text: string): boolean {
  return CLIENT_INJECTION_PATTERNS.some((re) => re.test(text));
}

function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

export class SecureUptoSkillsAIClient {
  constructor(private readonly cfg: SecureAIClientConfig) {}

  async sendChat(params: {
    assistant: "public" | "interns_os" | string;
    messages: { role: "user" | "assistant"; content: string }[];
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

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    const token = this.cfg.getAuthToken?.();
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    const csrf = this.cfg.getCsrfToken?.() || readCookie("uts_csrf");
    if (csrf) {
      headers["X-CSRF-Token"] = csrf;
    }

    const resp = await fetch(`${this.cfg.gatewayBaseUrl}/api/ai/chat`, {
      method: "POST",
      credentials: "include",
      headers,
      signal: params.signal,
      body: JSON.stringify({
        assistant: params.assistant,
        conversation_id: params.conversationId,
        messages: sanitizedMessages,
      }),
    });

    if (resp.status === 401 || resp.status === 403) {
      throw new Error("Authentication required for this assistant mode.");
    }
    if (resp.status === 429) {
      throw new Error("Rate limit reached. Please wait a moment and try again.");
    }
    if (!resp.ok) {
      throw new Error(`AI gateway error (${resp.status}).`);
    }
    return resp.json();
  }
}
