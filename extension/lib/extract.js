export const API_BASE = "http://127.0.0.1:8000";

const SECURITY_HEADER_NAMES = new Map(
  [
    "Content-Security-Policy",
    "Content-Security-Policy-Report-Only",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
  ].map((name) => [name.toLowerCase(), name]),
);

export function hostnameFromUrl(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

export function shouldAssess(details) {
  if (!details || details.type !== "main_frame") {
    return false;
  }
  if (typeof details.tabId !== "number" || details.tabId < 0) {
    return false;
  }
  return (
    typeof details.statusCode === "number" &&
    details.statusCode >= 200 &&
    details.statusCode < 300
  );
}

export function extractSecurityHeaders(responseHeaders) {
  const headers = [];
  if (!Array.isArray(responseHeaders)) {
    return headers;
  }
  for (const header of responseHeaders) {
    if (!header || typeof header.name !== "string") {
      continue;
    }
    const canonical = SECURITY_HEADER_NAMES.get(header.name.trim().toLowerCase());
    if (!canonical) {
      continue;
    }
    headers.push([canonical, typeof header.value === "string" ? header.value : ""]);
  }
  return headers;
}

export function parseSetCookieFlags(setCookieValues) {
  const cookies = [];
  for (const raw of setCookieValues) {
    if (typeof raw !== "string" || !raw.trim()) {
      continue;
    }
    const parts = raw.split(";");
    const first = parts[0];
    const equalIndex = first.indexOf("=");
    const name = (equalIndex === -1 ? first : first.slice(0, equalIndex)).trim();
    if (!name) {
      continue;
    }

    let secure = false;
    let httpOnly = false;
    let sameSite = null;
    for (const attribute of parts.slice(1)) {
      const trimmed = attribute.trim();
      if (!trimmed) {
        continue;
      }
      const attributeEqual = trimmed.indexOf("=");
      const key = (
        attributeEqual === -1 ? trimmed : trimmed.slice(0, attributeEqual)
      )
        .trim()
        .toLowerCase();
      const value =
        attributeEqual === -1 ? "" : trimmed.slice(attributeEqual + 1).trim();
      if (key === "secure") {
        secure = true;
      } else if (key === "httponly") {
        httpOnly = true;
      } else if (key === "samesite" && value) {
        const lower = value.toLowerCase();
        if (lower === "strict") {
          sameSite = "Strict";
        } else if (lower === "lax") {
          sameSite = "Lax";
        } else if (lower === "none") {
          sameSite = "None";
        } else {
          sameSite = value;
        }
      }
    }

    // Only the name and flags are kept. The cookie value is discarded here.
    cookies.push({
      name,
      secure,
      http_only: httpOnly,
      same_site: sameSite,
    });
  }
  return cookies;
}

export function buildAnalyzePayload({ url, responseHeaders }) {
  const hostname = hostnameFromUrl(url);
  if (!hostname) {
    throw new Error("Invalid page URL.");
  }

  const headers = [];
  const setCookieValues = [];
  if (Array.isArray(responseHeaders)) {
    for (const header of responseHeaders) {
      if (!header || typeof header.name !== "string") {
        continue;
      }
      const lower = header.name.trim().toLowerCase();
      const value = typeof header.value === "string" ? header.value : "";
      if (lower === "set-cookie") {
        setCookieValues.push(value);
        continue;
      }
      const canonical = SECURITY_HEADER_NAMES.get(lower);
      if (canonical) {
        headers.push([canonical, value]);
      }
    }
  }

  return {
    source: "extension",
    hostname,
    headers,
    cookies: parseSetCookieFlags(setCookieValues),
  };
}
