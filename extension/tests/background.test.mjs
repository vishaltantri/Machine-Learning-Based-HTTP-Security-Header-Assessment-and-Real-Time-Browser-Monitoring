import test from "node:test";
import assert from "node:assert/strict";

import { registerExtension } from "../background.js";

const REPORT = {
  id: null,
  created_at: "2026-12-21T12:00:00Z",
  source: "extension",
  hostname: "127.0.0.1",
  score: 0,
  class: "weak",
  findings: [],
  cookies: [],
  redirects: [],
  tls: null,
};

function fakeChrome() {
  const listeners = { before: [], headers: [], removed: [] };
  const store = {};
  const badges = {};

  const chrome = {
    webRequest: {
      onBeforeRequest: {
        addListener(fn, filter, options) {
          listeners.before.push({ fn, filter, options });
        },
      },
      onHeadersReceived: {
        addListener(fn, filter, options) {
          listeners.headers.push({ fn, filter, options });
        },
      },
    },
    tabs: {
      onRemoved: {
        addListener(fn) {
          listeners.removed.push(fn);
        },
      },
    },
    storage: {
      session: {
        async get(key) {
          return key in store ? { [key]: store[key] } : {};
        },
        async set(items) {
          Object.assign(store, items);
        },
        async remove(key) {
          delete store[key];
        },
      },
    },
    action: {
      setBadgeText({ tabId, text }) {
        badges[tabId] = { ...(badges[tabId] || {}), text };
        return Promise.resolve();
      },
      setBadgeBackgroundColor({ tabId, color }) {
        badges[tabId] = { ...(badges[tabId] || {}), color };
        return Promise.resolve();
      },
      setTitle({ tabId, title }) {
        badges[tabId] = { ...(badges[tabId] || {}), title };
        return Promise.resolve();
      },
    },
  };

  return { chrome, listeners, store, badges };
}

function okResponse(body) {
  return {
    ok: true,
    status: 200,
    async json() {
      return body;
    },
  };
}

function details(overrides = {}) {
  return {
    tabId: 7,
    type: "main_frame",
    url: "http://127.0.0.1:8080/secret/path?token=QUERY_SECRET",
    statusCode: 200,
    responseHeaders: [
      { name: "Content-Security-Policy", value: "script-src * 'unsafe-inline'" },
      {
        name: "Set-Cookie",
        value: "session=COOKIE_SECRET; Path=/; Secure; HttpOnly; SameSite=Lax",
      },
      { name: "Server", value: "nginx" },
    ],
    ...overrides,
  };
}

test("listeners observe main_frame only without blocking, with responseHeaders and extraHeaders", () => {
  const fake = fakeChrome();
  registerExtension(fake.chrome, async () => okResponse(REPORT));

  assert.equal(fake.listeners.headers.length, 1);
  const entry = fake.listeners.headers[0];
  assert.deepEqual(entry.filter.types, ["main_frame"]);
  assert.deepEqual(entry.options, ["responseHeaders", "extraHeaders"]);
  assert.equal(entry.options.includes("blocking"), false);
  assert.deepEqual(fake.listeners.before[0].filter.types, ["main_frame"]);
});

test("extension sends only hostname, security headers and cookie flags", async () => {
  const fake = fakeChrome();
  let captured = null;
  const fetchImpl = async (url, options) => {
    captured = { url, options };
    return okResponse(REPORT);
  };
  registerExtension(fake.chrome, fetchImpl);

  await fake.listeners.headers[0].fn(details());

  assert.equal(captured.url, "http://127.0.0.1:8000/analyze");
  assert.equal(captured.options.method, "POST");
  const body = JSON.parse(captured.options.body);
  assert.deepEqual(Object.keys(body).sort(), ["cookies", "headers", "hostname", "source"]);
  assert.equal(body.source, "extension");
  assert.equal(body.hostname, "127.0.0.1");
  assert.deepEqual(body.headers, [
    ["Content-Security-Policy", "script-src * 'unsafe-inline'"],
  ]);
  assert.deepEqual(body.cookies, [
    { name: "session", secure: true, http_only: true, same_site: "Lax" },
  ]);
  const text = captured.options.body;
  assert.equal(text.includes("COOKIE_SECRET"), false);
  assert.equal(text.includes("QUERY_SECRET"), false);
  assert.equal(text.includes("/secret/path"), false);
  assert.equal(text.includes("http://127.0.0.1:8080"), false);
  assert.equal(text.includes("nginx"), false);

  assert.equal(fake.store["tab:7"].status, "ready");
  assert.equal(fake.store["tab:7"].report.score, 0);
  assert.equal(fake.badges[7].text, "0");
  assert.equal(fake.badges[7].color, "#b91c1c");
});

test("navigation clears the old result and a stale in-flight result is ignored", async () => {
  const fake = fakeChrome();
  let resolveFetch;
  const pending = new Promise((resolve) => {
    resolveFetch = resolve;
  });
  const fetchImpl = () => pending;
  registerExtension(fake.chrome, fetchImpl);

  const oldRequest = fake.listeners.headers[0].fn(details());
  // Navigation starts while the old check is in flight.
  await fake.listeners.before[0].fn({ tabId: 7, type: "main_frame", url: "http://127.0.0.1:8080/next" });

  assert.equal("tab:7" in fake.store, false);
  assert.equal(fake.badges[7].text, "");
  assert.equal(fake.badges[7].title, "HeaderGuard");

  resolveFetch(okResponse(REPORT));
  await oldRequest;

  assert.equal("tab:7" in fake.store, false);
  assert.equal(fake.badges[7].text, "");
});

test("API failure shows API not running and clears the old result", async () => {
  const fake = fakeChrome();
  registerExtension(fake.chrome, async () => {
    throw new TypeError("fetch failed");
  });

  await fake.listeners.headers[0].fn(details());

  assert.equal(fake.store["tab:7"].status, "error");
  assert.equal(fake.store["tab:7"].code, "api_unreachable");
  assert.equal("report" in fake.store["tab:7"], false);
  assert.equal(fake.badges[7].text, "!");
  assert.equal(fake.badges[7].title, "HeaderGuard: API not running");
});

test("non-2xx pages are not assessed and do not keep an old report", async () => {
  const fake = fakeChrome();
  let calls = 0;
  registerExtension(fake.chrome, async () => {
    calls += 1;
    return okResponse(REPORT);
  });

  await fake.listeners.headers[0].fn(details());
  assert.equal(fake.store["tab:7"].status, "ready");

  await fake.listeners.headers[0].fn(details({ statusCode: 404 }));
  assert.equal(fake.store["tab:7"].status, "skipped");
  assert.equal(fake.store["tab:7"].httpStatus, 404);
  assert.equal("report" in fake.store["tab:7"], false);
  assert.equal(fake.badges[7].text, "?");
  assert.equal(calls, 1);

  const before = "tab:7" in fake.store;
  assert.equal(before, true);
  await fake.listeners.headers[0].fn(details({ statusCode: 500 }));
  assert.equal(fake.store["tab:7"].status, "skipped");
  assert.equal(calls, 1);
});

test("redirect responses are skipped until the final response", async () => {
  const fake = fakeChrome();
  let calls = 0;
  registerExtension(fake.chrome, async () => {
    calls += 1;
    return okResponse(REPORT);
  });

  await fake.listeners.headers[0].fn(details({ statusCode: 301 }));
  assert.equal(calls, 0);
  assert.equal("tab:7" in fake.store, false);

  await fake.listeners.headers[0].fn(details({ statusCode: 200 }));
  assert.equal(calls, 1);
  assert.equal(fake.store["tab:7"].status, "ready");
});

test("sub-frame and subresource responses are ignored", async () => {
  const fake = fakeChrome();
  let calls = 0;
  registerExtension(fake.chrome, async () => {
    calls += 1;
    return okResponse(REPORT);
  });

  await fake.listeners.headers[0].fn(details({ type: "sub_frame" }));
  await fake.listeners.headers[0].fn(details({ type: "xmlhttprequest" }));
  assert.equal(calls, 0);
  assert.equal("tab:7" in fake.store, false);
});

test("API error returns an error state without a report", async () => {
  const fake = fakeChrome();
  registerExtension(fake.chrome, async () => ({
    ok: false,
    status: 422,
    async json() {
      return { error: { code: "validation_error", message: "Bad field." } };
    },
  }));

  await fake.listeners.headers[0].fn(details());
  assert.equal(fake.store["tab:7"].status, "error");
  assert.equal(fake.store["tab:7"].code, "api_error");
  assert.equal(fake.store["tab:7"].message, "Bad field.");
  assert.equal("report" in fake.store["tab:7"], false);
});

test("closing a tab removes its stored result", async () => {
  const fake = fakeChrome();
  const fetchImpl = async () => okResponse(REPORT);
  registerExtension(fake.chrome, fetchImpl);
  await fake.listeners.headers[0].fn(details());
  assert.equal("tab:7" in fake.store, true);

  await fake.listeners.removed[0](7);
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal("tab:7" in fake.store, false);
});
