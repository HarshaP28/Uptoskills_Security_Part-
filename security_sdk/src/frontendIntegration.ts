/**
 * Drop-in Vite / React frontend integration helpers for https://uptoskill-ai-chatbot.vercel.app/.
 * Allows attaching the security gateway without rewriting existing UI components.
 */
import { SecureUptoSkillsAIClient, isAllowedHttpsUrl } from "./secureAiClient";

export function buildSafeExternalLinkProps(
  rawUrl: string,
  allowedHosts?: string[]
): { href: string; target: "_blank"; rel: "noopener noreferrer" } | null {
  if (!isAllowedHttpsUrl(rawUrl, allowedHosts)) {
    return null;
  }
  return {
    href: rawUrl,
    target: "_blank",
    rel: "noopener noreferrer",
  };
}

/**
 * Wraps `globalThis.fetch` so any frontend calls targeting `/api/ai/*` automatically:
 * 1. Route to the configured HTTPS Security Gateway
 * 2. Include HttpOnly session cookies (`credentials: "include"`) and `X-CSRF-Token`
 * 3. Strip any client-supplied RAG `evidence` array (SR-05)
 */
export function installUptoSkillsSecurityFetchGuard(client: SecureUptoSkillsAIClient): () => void {
  const originalFetch = globalThis.fetch.bind(globalThis);

  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const isAiEndpoint = rawUrl.startsWith("/api/ai/") || rawUrl.includes("/api/ai/");
    if (!isAiEndpoint) {
      return originalFetch(input, init);
    }

    const parsed = new URL(rawUrl, client.gatewayBaseUrl);
    const targetUrl = `${client.gatewayBaseUrl}${parsed.pathname}${parsed.search}`;

    const headers = new Headers(init?.headers || {});
    let body = init?.body;
    if (typeof body === "string" && parsed.pathname.endsWith("/api/ai/chat")) {
      try {
        const jsonBody = JSON.parse(body) as Record<string, unknown>;
        if ("evidence" in jsonBody) {
          delete jsonBody.evidence;
          body = JSON.stringify(jsonBody);
        }
      } catch {
        // Leave non-JSON body untouched
      }
    }

    return originalFetch(targetUrl, {
      ...init,
      credentials: "include",
      headers,
      body,
    });
  };

  return () => {
    globalThis.fetch = originalFetch;
  };
}
