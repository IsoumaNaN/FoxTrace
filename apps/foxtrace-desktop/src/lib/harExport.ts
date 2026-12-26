export interface HarNameValue {
  name: string;
  value: string;
}

export interface HarEntry {
  startedDateTime: string;
  time: number;
  request: {
    method: string;
    url: string;
    httpVersion: string;
    cookies: HarNameValue[];
    headers: HarNameValue[];
    queryString: HarNameValue[];
    postData?: {
      mimeType: string;
      text?: string;
    };
    headersSize: number;
    bodySize: number;
  };
  response: {
    status: number;
    statusText: string;
    httpVersion: string;
    cookies: HarNameValue[];
    headers: HarNameValue[];
    content: {
      size: number;
      mimeType: string;
      text?: string;
    };
    redirectURL: string;
    headersSize: number;
    bodySize: number;
  };
}

export interface HarDocument {
  log: {
    version: string;
    creator: { name: string; version: string };
    entries: HarEntry[];
  };
}

const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-session-token",
  "x-session-id",
  "api-key",
]);

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "api_key",
  "apikey",
  "key",
  "secret",
  "password",
  "passwd",
  "auth",
  "sig",
  "signature",
  "session",
  "session_id",
]);

export const REDACTED_VALUE = "[REDACTED]";

export function isSensitiveHeader(name: string): boolean {
  const lower = name.trim().toLowerCase();
  if (SENSITIVE_HEADER_NAMES.has(lower)) {
    return true;
  }
  return (
    lower.includes("token") ||
    lower.includes("secret") ||
    lower.includes("cookie") ||
    lower.includes("auth") ||
    lower.includes("api-key")
  );
}

export function redactUrlSecrets(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = REDACTED_VALUE;
      parsed.password = REDACTED_VALUE;
    }
    const keys = Array.from(parsed.searchParams.keys());
    for (const k of keys) {
      const lower = k.toLowerCase();
      if (
        SENSITIVE_QUERY_KEYS.has(lower) ||
        lower.includes("token") ||
        lower.includes("secret") ||
        lower.includes("password")
      ) {
        parsed.searchParams.set(k, REDACTED_VALUE);
      }
    }
    return parsed.toString();
  } catch {
    return rawUrl;
  }
}

export function redactHeaders(headers: HarNameValue[]): HarNameValue[] {
  return headers.map((h) =>
    isSensitiveHeader(h.name) ? { name: h.name, value: REDACTED_VALUE } : { ...h },
  );
}

export function redactHarDocument(doc: HarDocument): HarDocument {
  return {
    log: {
      ...doc.log,
      entries: doc.log.entries.map((entry) => ({
        ...entry,
        request: {
          ...entry.request,
          url: redactUrlSecrets(entry.request.url),
          headers: redactHeaders(entry.request.headers),
          cookies: entry.request.cookies.map((c) => ({
            name: c.name,
            value: REDACTED_VALUE,
          })),
          queryString: entry.request.queryString.map((q) => {
            const lower = q.name.toLowerCase();
            return SENSITIVE_QUERY_KEYS.has(lower) ||
              lower.includes("token") ||
              lower.includes("secret")
              ? { name: q.name, value: REDACTED_VALUE }
              : { ...q };
          }),
        },
        response: {
          ...entry.response,
          headers: redactHeaders(entry.response.headers),
          cookies: entry.response.cookies.map((c) => ({
            name: c.name,
            value: REDACTED_VALUE,
          })),
          redirectURL: entry.response.redirectURL
            ? redactUrlSecrets(entry.response.redirectURL)
            : "",
        },
      })),
    },
  };
}
