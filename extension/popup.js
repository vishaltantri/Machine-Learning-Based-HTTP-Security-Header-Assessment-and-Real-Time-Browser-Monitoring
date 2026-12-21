import { popupMessage } from "./lib/popup-message.js";

const CLASS_LABELS = {
  good: "Good",
  needs_review: "Needs review",
  weak: "Weak",
};

const COOKIE_FLAG_LABELS = {
  missing_secure: "Add Secure",
  missing_http_only: "Add HttpOnly",
  missing_same_site: "Add SameSite",
};

const root = document.getElementById("root");

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }
  return node;
}

function clearRoot() {
  root.replaceChildren();
}

function renderMessage(message) {
  clearRoot();
  const boxClass =
    message.kind === "api_down" || message.kind === "error"
      ? "box error"
      : message.kind === "skipped"
        ? "box warn"
        : "box info";
  const box = element("section", boxClass);
  box.appendChild(element("h2", null, message.heading));
  box.appendChild(element("p", null, message.body));
  root.appendChild(box);
}

function renderFinding(finding) {
  const card = element("article", "finding");
  const head = element("div", "finding-head");
  head.appendChild(element("strong", null, finding.header));
  head.appendChild(element("span", `severity ${finding.severity || ""}`, finding.severity || "info"));
  head.appendChild(element("span", "lost", `${finding.points_lost} points lost`));
  card.appendChild(head);

  card.appendChild(element("p", null, finding.message));
  card.appendChild(element("p", "muted", finding.reason));

  const fix = finding.fix || {};
  for (const [label, key] of [
    ["Nginx", "nginx"],
    ["Apache", "apache"],
    ["Express", "express"],
  ]) {
    if (!fix[key]) {
      continue;
    }
    const fixBox = element("div", "fix");
    fixBox.appendChild(element("div", "fix-label", label));
    const pre = element("pre");
    pre.appendChild(element("code", null, fix[key]));
    fixBox.appendChild(pre);
    card.appendChild(fixBox);
  }

  if (fix.warning) {
    card.appendChild(element("p", "warning", `Warning: ${fix.warning}`));
  }
  return card;
}

function renderCookies(cookies) {
  const section = element("section", "section");
  section.appendChild(element("h3", null, `Cookie flags (${cookies.length})`));
  if (cookies.length === 0) {
    section.appendChild(element("p", "muted", "No cookies in this report."));
    return section;
  }
  for (const cookie of cookies) {
    const row = element("div", "cookie-row");
    const name = element("span", "mono", cookie.name);
    row.appendChild(name);
    const flags = [
      cookie.secure ? "Secure" : "no Secure",
      cookie.http_only ? "HttpOnly" : "no HttpOnly",
      cookie.same_site ? `SameSite=${cookie.same_site}` : "no SameSite",
    ].join(" · ");
    row.appendChild(element("div", "muted", flags));
    if (Array.isArray(cookie.findings) && cookie.findings.length > 0) {
      const labels = cookie.findings.map((flag) => COOKIE_FLAG_LABELS[flag] || flag);
      row.appendChild(element("div", "warning", `Missing: ${labels.join(", ")}`));
    }
    section.appendChild(row);
  }
  section.appendChild(
    element("p", "foot", "Only cookie names and flags are shown. Cookie values are never sent."),
  );
  return section;
}

function renderReport(report) {
  clearRoot();

  const head = element("section", "box report-head");
  const left = element("div");
  left.appendChild(element("div", "host", report.hostname || "No hostname"));
  left.appendChild(element("p", "muted", report.created_at || ""));
  head.appendChild(left);

  const score = element("div", "score");
  score.appendChild(element("div", "value", report.score));
  score.appendChild(element("div", "label", "Score out of 100"));
  const classValue = report.class || "";
  score.appendChild(
    element("span", `badge ${classValue}`, CLASS_LABELS[classValue] || classValue),
  );
  head.appendChild(score);
  root.appendChild(head);

  const findingsSection = element("section", "section");
  const findings = Array.isArray(report.findings) ? report.findings : [];
  findingsSection.appendChild(element("h3", null, `Findings (${findings.length})`));
  if (findings.length === 0) {
    const box = element("p", "box info", "No findings. All checks passed.");
    findingsSection.appendChild(box);
  } else {
    for (const finding of findings) {
      findingsSection.appendChild(renderFinding(finding));
    }
  }
  root.appendChild(findingsSection);

  const cookies = Array.isArray(report.cookies) ? report.cookies : [];
  root.appendChild(renderCookies(cookies));

  root.appendChild(
    element(
      "p",
      "foot",
      "Extension checks are not saved. Scores and findings come from the HeaderGuard API.",
    ),
  );
}

function renderState(state, tabUrl) {
  const message = popupMessage(state, tabUrl);
  if (message.kind === "report") {
    renderReport(state.report);
    return;
  }
  renderMessage(message);
}

async function init() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs && tabs[0] ? tabs[0] : null;
    if (!tab || typeof tab.id !== "number") {
      renderMessage({
        kind: "reload",
        heading: "Reload this page",
        body: "Open an http or https page, then reload it.",
      });
      return;
    }

    const key = `tab:${tab.id}`;
    const tabUrl = tab.url || "";

    async function update() {
      try {
        const data = await chrome.storage.session.get(key);
        renderState(data ? data[key] : undefined, tabUrl);
      } catch {
        renderMessage({
          kind: "error",
          heading: "Could not read the result",
          body: "Reload this page to try again.",
        });
      }
    }

    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== "session" || !changes[key]) {
        return;
      }
      renderState(changes[key].newValue, tabUrl);
    });

    await update();
  } catch {
    renderMessage({
      kind: "error",
      heading: "Reload this page",
      body: "HeaderGuard could not read this tab. Reload this page to try again.",
    });
  }
}

init();
