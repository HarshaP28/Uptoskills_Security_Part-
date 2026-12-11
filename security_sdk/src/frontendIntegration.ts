/**
 * Drop-in Vite / React frontend integration helpers for https://uptoskill-ai-chatbot.vercel.app/.
 * Allows attaching the production HTTPS Security Gateway without rewriting existing UI components.
 */
import { SecureAIClientConfig, SecureUptoSkillsAIClient, isAllowedHttpsUrl } from "./secureAiClient";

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
 * 2. Include HttpOnly session cookies (`credentials: "include"`), CSRF & Auth headers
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
    const defaultHeaders = client.getAuthHeaders(false);
    for (const [k, v] of Object.entries(defaultHeaders)) {
      if (!headers.has(k)) {
        headers.set(k, v);
      }
    }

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

/**
 * One-line production initializer for Vite `src/main.tsx`.
 * Installs the fetch guard and pre-warms `/api/ai/session` for CSRF + cookie binding.
 */
export async function bootstrapUptoSkillsSecurity(cfg: SecureAIClientConfig): Promise<{
  client: SecureUptoSkillsAIClient;
  uninstall: () => void;
}> {
  const client = new SecureUptoSkillsAIClient({ autoInitSession: true, ...cfg });
  const uninstall = installUptoSkillsSecurityFetchGuard(client);
  try {
    await client.initSession();
  } catch {
    // Keep fetch guard active even if initial offline/session bootstrap fails
  }
  return { client, uninstall };
}
