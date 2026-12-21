import { API_BASE, buildAnalyzePayload, hostnameFromUrl, shouldAssess } from "./lib/extract.js";

const STORAGE_PREFIX = "tab:";
const URL_FILTER = { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] };
const OBSERVE_OPTIONS = ["responseHeaders", "extraHeaders"];

function storageKey(tabId) {
  return `${STORAGE_PREFIX}${tabId}`;
}

export function registerExtension(chromeApi = chrome, fetchImpl = fetch) {
  const requestSeq = new Map();

  function setBadge(tabId, text, color, title) {
    chromeApi.action.setBadgeText({ tabId, text }).catch(() => {});
    if (color) {
      chromeApi.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
    }
    chromeApi.action.setTitle({ tabId, title: title || "HeaderGuard" }).catch(() => {});
  }

  async function saveState(tabId, state) {
    await chromeApi.storage.session.set({ [storageKey(tabId)]: state });
  }

  async function clearState(tabId) {
    await chromeApi.storage.session.remove(storageKey(tabId));
  }

  function clearTab(tabId) {
    requestSeq.set(tabId, (requestSeq.get(tabId) || 0) + 1);
    return clearState(tabId).catch(() => {});
  }

  async function handleBeforeRequest(details) {
    try {
      if (!details || details.type !== "main_frame" || details.tabId < 0) {
        return;
      }
      await clearTab(details.tabId);
      setBadge(details.tabId, "", null, "HeaderGuard");
    } catch {
      // Never let an old result stay because of a cleanup error.
    }
  }

  async function handleHeadersReceived(details) {
    if (
      !details ||
      details.type !== "main_frame" ||
      typeof details.tabId !== "number" ||
      details.tabId < 0
    ) {
      return;
    }

    const tabId = details.tabId;
    const status = details.statusCode;

    // A redirect hop is not a final page. Wait for the final response.
    if (typeof status === "number" && status >= 300 && status < 400) {
      return;
    }

    const seq = (requestSeq.get(tabId) || 0) + 1;
    requestSeq.set(tabId, seq);

    try {
      await clearState(tabId);
      if (requestSeq.get(tabId) !== seq) {
        return;
      }

      const pageHost = hostnameFromUrl(details.url);
      if (!shouldAssess(details)) {
        await saveState(tabId, {
          status: "skipped",
          httpStatus: status,
          hostname: pageHost,
        });
        setBadge(
          tabId,
          "?",
          "#6b7280",
          `HeaderGuard: page status ${status} is not assessed`,
        );
        return;
      }

      const payload = buildAnalyzePayload({
        url: details.url,
        responseHeaders: details.responseHeaders || [],
      });

      await saveState(tabId, { status: "pending", hostname: payload.hostname });
      setBadge(tabId, "...", "#6b7280", "HeaderGuard: checking headers");

      let response;
      let data = null;
      try {
        response = await fetchImpl(`${API_BASE}/analyze`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        try {
          data = await response.json();
        } catch {
          data = null;
        }
      } catch {
        if (requestSeq.get(tabId) !== seq) {
          return;
        }
        await saveState(tabId, {
          status: "error",
          code: "api_unreachable",
          message: "API not running",
          hostname: payload.hostname,
        });
        setBadge(tabId, "!", "#dc2626", "HeaderGuard: API not running");
        return;
      }

      if (requestSeq.get(tabId) !== seq) {
        return;
      }

      if (!response.ok) {
        const message =
          (data && data.error && data.error.message) ||
          `API returned status ${response.status}.`;
        await saveState(tabId, {
          status: "error",
          code: "api_error",
          message,
          hostname: payload.hostname,
        });
        setBadge(tabId, "!", "#dc2626", "HeaderGuard: API error");
        return;
      }

      if (!data || typeof data !== "object" || typeof data.score !== "number") {
        await saveState(tabId, {
          status: "error",
          code: "api_error",
          message: "The API returned an invalid response.",
          hostname: payload.hostname,
        });
        setBadge(tabId, "!", "#dc2626", "HeaderGuard: API error");
        return;
      }

      await saveState(tabId, {
        status: "ready",
        hostname: payload.hostname,
        report: data,
      });
      const color =
        data.class === "good"
          ? "#15803d"
          : data.class === "needs_review"
            ? "#b45309"
            : "#b91c1c";
      setBadge(
        tabId,
        String(data.score),
        color,
        `HeaderGuard: score ${data.score} (${data.class})`,
      );
    } catch {
      if (requestSeq.get(tabId) !== seq) {
        return;
      }
      await saveState(tabId, {
        status: "error",
        code: "api_error",
        message: "Could not check this page.",
        hostname: hostnameFromUrl(details.url),
      }).catch(() => {});
      setBadge(tabId, "!", "#dc2626", "HeaderGuard: check failed");
    }
  }

  chromeApi.webRequest.onBeforeRequest.addListener(
    (details) => handleBeforeRequest(details),
    URL_FILTER,
  );

  chromeApi.webRequest.onHeadersReceived.addListener(
    (details) => handleHeadersReceived(details),
    URL_FILTER,
    OBSERVE_OPTIONS,
  );

  chromeApi.tabs.onRemoved.addListener((tabId) => {
    requestSeq.delete(tabId);
    clearState(tabId).catch(() => {});
  });
}

if (typeof chrome !== "undefined" && chrome.webRequest) {
  registerExtension(chrome);
}
