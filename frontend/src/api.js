const configuredBase = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

export const API_BASE = configuredBase.replace(/\/$/, "");

export class ApiError extends Error {
  constructor(message, { status = 0, code = "network_error" } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

async function request(path, { method = "GET", body } = {}) {
  const headers = {};
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(
      `Could not reach the API at ${API_BASE}. Start the backend and try again.`,
      { code: "network_error" },
    );
  }

  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const error = data && data.error ? data.error : {};
    throw new ApiError(
      error.message || `Request failed with HTTP status ${response.status}.`,
      {
        status: response.status,
        code: error.code || "unknown_error",
      },
    );
  }

  return data;
}

export function scanUrl(url) {
  return request("/scan", { method: "POST", body: { url } });
}

export function analyzeHeaders({ hostname, headers, cookies }) {
  const payload = { source: "manual", headers, cookies };
  if (hostname) {
    payload.hostname = hostname;
  }
  return request("/analyze", { method: "POST", body: payload });
}

export function getAssessment(id) {
  return request(`/assessments/${encodeURIComponent(id)}`);
}

export function getStats() {
  return request("/stats");
}

export function getDataset({
  source,
  class: scoreClass,
  limit = 50,
  offset = 0,
} = {}) {
  const params = new URLSearchParams();
  if (source) {
    params.set("source", source);
  }
  if (scoreClass) {
    params.set("class", scoreClass);
  }
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  return request(`/dataset?${params.toString()}`);
}
