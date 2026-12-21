import test from "node:test";
import assert from "node:assert/strict";

import { popupMessage } from "../lib/popup-message.js";

const report = {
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

test("no result asks the user to reload this page", () => {
  const message = popupMessage(undefined, "http://127.0.0.1:8080/");
  assert.equal(message.kind, "reload");
  assert.equal(message.heading, "Reload this page");
});

test("API failure shows API not running and asks for reload without a report", () => {
  const message = popupMessage(
    { status: "error", code: "api_unreachable", hostname: "127.0.0.1" },
    "http://127.0.0.1:8080/",
  );
  assert.equal(message.kind, "api_down");
  assert.equal(message.heading, "API not running");
  assert.match(message.body, /reload this page/i);
  assert.notEqual(message.kind, "report");
});

test("API error shows the message and asks for reload", () => {
  const message = popupMessage(
    { status: "error", code: "api_error", message: "Bad request.", hostname: "127.0.0.1" },
    "http://127.0.0.1:8080/",
  );
  assert.equal(message.kind, "error");
  assert.equal(message.heading, "API error");
  assert.match(message.body, /Bad request/);
  assert.match(message.body, /Reload this page/);
});

test("non-2xx page is not assessed", () => {
  const message = popupMessage(
    { status: "skipped", httpStatus: 404, hostname: "127.0.0.1" },
    "http://127.0.0.1:8080/",
  );
  assert.equal(message.kind, "skipped");
  assert.equal(message.heading, "Page not assessed");
  assert.match(message.body, /status 404/);
});

test("a ready report shows only for the matching hostname", () => {
  const sameHost = popupMessage(
    { status: "ready", hostname: "127.0.0.1", report },
    "http://127.0.0.1:8080/",
  );
  assert.equal(sameHost.kind, "report");

  const otherHost = popupMessage(
    { status: "ready", hostname: "127.0.0.1", report },
    "http://127.0.0.1:8081/",
  );
  assert.equal(otherHost.kind, "report");

  const movedHost = popupMessage(
    { status: "ready", hostname: "127.0.0.1", report },
    "https://example.com/",
  );
  assert.equal(movedHost.kind, "reload");
  assert.equal(movedHost.heading, "Reload this page");
});

test("non-http pages cannot be checked", () => {
  const message = popupMessage({ status: "ready", hostname: "127.0.0.1", report }, "chrome://extensions/");
  assert.equal(message.kind, "unsupported");
  assert.equal(message.heading, "This page cannot be checked");
});
