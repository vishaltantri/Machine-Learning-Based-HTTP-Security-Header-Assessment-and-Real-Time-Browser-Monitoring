import { hostnameFromUrl } from "./extract.js";

export function popupMessage(state, tabUrl) {
  const urlKnown = typeof tabUrl === "string" && tabUrl.length > 0;
  const isWebPage = /^https?:\/\//i.test(tabUrl || "");

  if (urlKnown && !isWebPage) {
    return {
      kind: "unsupported",
      heading: "This page cannot be checked",
      body: "Open an http or https page, then reload it.",
    };
  }

  if (!state) {
    return {
      kind: "reload",
      heading: "Reload this page",
      body: "HeaderGuard checks a page when it loads. Reload this page to see the result.",
    };
  }

  if (state.hostname) {
    const currentHost = hostnameFromUrl(tabUrl || "");
    if (currentHost && state.hostname !== currentHost) {
      // The tab moved to another host. Never show the old result.
      return {
        kind: "reload",
        heading: "Reload this page",
        body: "This page changed. Reload this page to run a new check.",
      };
    }
  }

  if (state.status === "pending") {
    return {
      kind: "pending",
      heading: "Checking headers...",
      body: state.hostname ? `Checking ${state.hostname}.` : "Checking headers.",
    };
  }

  if (state.status === "error") {
    if (state.code === "api_unreachable") {
      return {
        kind: "api_down",
        heading: "API not running",
        body: "Start the HeaderGuard API on http://127.0.0.1:8000, then reload this page to try again.",
      };
    }
    return {
      kind: "error",
      heading: "API error",
      body: `${state.message || "The check failed."} Reload this page to try again.`,
    };
  }

  if (state.status === "skipped") {
    return {
      kind: "skipped",
      heading: "Page not assessed",
      body: `This page returned status ${state.httpStatus}. HeaderGuard only checks 2xx pages. Reload this page after it loads normally.`,
    };
  }

  if (state.status === "ready" && state.report) {
    return {
      kind: "report",
      heading: "Report",
      body: "",
    };
  }

  return {
    kind: "reload",
    heading: "Reload this page",
    body: "Reload this page to run a new check.",
  };
}
