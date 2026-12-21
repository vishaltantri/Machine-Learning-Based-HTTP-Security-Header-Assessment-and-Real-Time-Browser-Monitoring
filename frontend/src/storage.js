const RECENT_KEY = "headerguard.recent.v1";

export function readRecent() {
  try {
    const raw = window.localStorage.getItem(RECENT_KEY);
    const list = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(list)) {
      return [];
    }
    return list.filter((item) => item && typeof item.id === "number");
  } catch {
    return [];
  }
}

export function rememberReport(report) {
  if (!report || typeof report.id !== "number") {
    return;
  }
  const entry = {
    id: report.id,
    hostname: report.hostname,
    score: report.score,
    class: report.class,
    created_at: report.created_at,
    source: report.source,
  };
  const next = [
    entry,
    ...readRecent().filter((item) => item.id !== entry.id),
  ].slice(0, 12);
  try {
    window.localStorage.setItem(RECENT_KEY, JSON.stringify(next));
  } catch {
    // Recent history is a convenience only. Ignore storage errors.
  }
}
