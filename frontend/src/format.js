export const CLASS_LABELS = {
  good: "Good",
  needs_review: "Needs review",
  weak: "Weak",
};

export function classLabel(value) {
  return CLASS_LABELS[value] || String(value || "Unknown");
}

export function sourceLabel(value) {
  if (value === "scan") return "URL scan";
  if (value === "manual") return "Manual check";
  if (value === "extension") return "Extension";
  return String(value || "Unknown");
}

export function cookieFlagLabel(flag) {
  if (flag === "missing_secure") return "Add Secure";
  if (flag === "missing_http_only") return "Add HttpOnly";
  if (flag === "missing_same_site") return "Add SameSite";
  return String(flag);
}

export function parseHeadersText(text) {
  const headers = [];
  const lines = String(text || "").split(/\r?\n/);
  lines.forEach((rawLine, index) => {
    const line = rawLine.trim();
    if (!line) {
      return;
    }
    if (/^HTTP\/\d/i.test(line)) {
      return;
    }
    const colon = line.indexOf(":");
    if (colon === -1) {
      throw new Error(`Line ${index + 1} has no colon. Use "Name: value".`);
    }
    const name = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();
    if (!name) {
      throw new Error(`Line ${index + 1} has no header name.`);
    }
    headers.push([name, value]);
  });
  return headers;
}

export function findingsDiff(beforeFindings = [], afterFindings = []) {
  const beforeIds = new Set(beforeFindings.map((finding) => finding.id));
  const afterIds = new Set(afterFindings.map((finding) => finding.id));
  return {
    fixed: beforeFindings.filter((finding) => !afterIds.has(finding.id)),
    remaining: afterFindings.filter((finding) => beforeIds.has(finding.id)),
    added: afterFindings.filter((finding) => !beforeIds.has(finding.id)),
  };
}
