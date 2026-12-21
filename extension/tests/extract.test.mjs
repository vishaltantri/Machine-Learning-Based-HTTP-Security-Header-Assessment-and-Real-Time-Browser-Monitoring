import test from "node:test";
import assert from "node:assert/strict";

import {
  buildAnalyzePayload,
  extractSecurityHeaders,
  hostnameFromUrl,
  parseSetCookieFlags,
  shouldAssess,
} from "../lib/extract.js";

test("payload keeps only the six headers and report-only CSP, and keeps repeats", () => {
  const responseHeaders = [
    { name: "Content-Security-Policy", value: "default-src 'self'" },
    { name: "content-security-policy", value: "frame-ancestors 'none'" },
    { name: "Content-Security-Policy-Report-Only", value: "default-src *" },
    { name: "Strict-Transport-Security", value: "max-age=31536000" },
    { name: "X-Frame-Options", value: "DENY" },
    { name: "X-Content-Type-Options", value: "nosniff" },
    { name: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
    { name: "Permissions-Policy", value: "geolocation=()" },
    { name: "Server", value: "nginx" },
    { name: "Set-Cookie", value: "session=TOP_SECRET_COOKIE; Secure; HttpOnly; SameSite=Lax" },
    { name: "Date", value: "Mon, 21 Dec 2026 12:00:00 GMT" },
    { name: "X-Powered-By", value: "Express" },
  ];

  const payload = buildAnalyzePayload({
    url: "http://127.0.0.1:8080/private/path?token=QUERY_SECRET",
    responseHeaders,
  });

  assert.deepEqual(Object.keys(payload).sort(), ["cookies", "headers", "hostname", "source"]);
  assert.equal(payload.source, "extension");
  assert.equal(payload.hostname, "127.0.0.1");
  assert.deepEqual(payload.headers, [
    ["Content-Security-Policy", "default-src 'self'"],
    ["Content-Security-Policy", "frame-ancestors 'none'"],
    ["Content-Security-Policy-Report-Only", "default-src *"],
    ["Strict-Transport-Security", "max-age=31536000"],
    ["X-Frame-Options", "DENY"],
    ["X-Content-Type-Options", "nosniff"],
    ["Referrer-Policy", "strict-origin-when-cross-origin"],
    ["Permissions-Policy", "geolocation=()"],
  ]);
  assert.deepEqual(payload.cookies, [
    {
      name: "session",
      secure: true,
      http_only: true,
      same_site: "Lax",
    },
  ]);
});

test("cookie values and full URLs are never sent", () => {
  const cookieSecret = "COOKIE_VALUE_MUST_NOT_LEAVE_12345";
  const pathSecret = "hidden-path";
  const querySecret = "secret_token_67890";
  const responseHeaders = [
    { name: "Content-Security-Policy", value: "default-src 'self'" },
    {
      name: "Set-Cookie",
      value: `session=${cookieSecret}; Path=/; Secure; HttpOnly; SameSite=Strict`,
    },
    {
      name: "Set-Cookie",
      value: `prefs=${cookieSecret}more; HttpOnly`,
    },
  ];
  const payload = buildAnalyzePayload({
    url: `http://127.0.0.1:8080/${pathSecret}?token=${querySecret}`,
    responseHeaders,
  });
  const text = JSON.stringify(payload);

  assert.equal(payload.hostname, "127.0.0.1");
  assert.equal(text.includes(cookieSecret), false);
  assert.equal(text.includes(pathSecret), false);
  assert.equal(text.includes(querySecret), false);
  assert.equal(text.includes("http://"), false);
  assert.equal(text.includes("https://"), false);
  assert.equal(text.includes("/"), false);
  assert.equal("value" in payload.cookies[0], false);
  assert.deepEqual(payload.cookies, [
    { name: "session", secure: true, http_only: true, same_site: "Strict" },
    { name: "prefs", secure: false, http_only: true, same_site: null },
  ]);
});

test("Set-Cookie parsing keeps names and flags only", () => {
  const cookies = parseSetCookieFlags([
    "session=abc=def; Path=/; secure; HTTPONLY; samesite=none",
    "theme=dark",
    "token=SECRET; SameSite=Lax",
    "broken=value; Domain=example.com",
    "",
  ]);
  assert.deepEqual(cookies, [
    { name: "session", secure: true, http_only: true, same_site: "None" },
    { name: "theme", secure: false, http_only: false, same_site: null },
    { name: "token", secure: false, http_only: false, same_site: "Lax" },
    { name: "broken", secure: false, http_only: false, same_site: null },
  ]);
  assert.equal(JSON.stringify(cookies).includes("SECRET"), false);
});

test("only 2xx main_frame requests are assessed", () => {
  const base = {
    type: "main_frame",
    tabId: 3,
    url: "http://127.0.0.1:8080/",
    statusCode: 200,
  };
  assert.equal(shouldAssess(base), true);
  assert.equal(shouldAssess({ ...base, statusCode: 204 }), true);
  assert.equal(shouldAssess({ ...base, statusCode: 301 }), false);
  assert.equal(shouldAssess({ ...base, statusCode: 404 }), false);
  assert.equal(shouldAssess({ ...base, statusCode: 500 }), false);
  assert.equal(shouldAssess({ ...base, type: "xmlhttprequest" }), false);
  assert.equal(shouldAssess({ ...base, type: "sub_frame" }), false);
  assert.equal(shouldAssess({ ...base, tabId: -1 }), false);
});

test("extractSecurityHeaders canonicalizes names and keeps repeats", () => {
  assert.deepEqual(
    extractSecurityHeaders([
      { name: "strict-transport-security", value: "max-age=1" },
      { name: "Strict-Transport-Security", value: "max-age=2" },
      { name: "content-type", value: "text/html" },
      { name: "Content-Security-Policy-Report-Only", value: "default-src 'self'" },
    ]),
    [
      ["Strict-Transport-Security", "max-age=1"],
      ["Strict-Transport-Security", "max-age=2"],
      ["Content-Security-Policy-Report-Only", "default-src 'self'"],
    ],
  );
});

test("hostnameFromUrl returns only the hostname", () => {
  assert.equal(
    hostnameFromUrl("http://127.0.0.1:8080/secret/path?token=abc#frag"),
    "127.0.0.1",
  );
  assert.equal(hostnameFromUrl("https://Example.COM:443/path"), "example.com");
  assert.equal(hostnameFromUrl("not a url"), null);
});

test("demo weak and strong payloads match the expected shape", () => {
  const weak = buildAnalyzePayload({
    url: "http://127.0.0.1:8080/",
    responseHeaders: [
      { name: "Content-Security-Policy", value: "script-src * 'unsafe-inline' 'unsafe-eval'; object-src *" },
      { name: "Strict-Transport-Security", value: "max-age=0" },
      { name: "X-Frame-Options", value: "ALLOW-FROM https://example.com" },
      { name: "Referrer-Policy", value: "unsafe-url" },
    ],
  });
  assert.equal(weak.source, "extension");
  assert.equal(weak.hostname, "127.0.0.1");
  assert.equal(weak.headers.length, 4);
  assert.deepEqual(weak.cookies, []);

  const strong = buildAnalyzePayload({
    url: "http://127.0.0.1:8081/",
    responseHeaders: [
      { name: "Content-Security-Policy", value: "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" },
      { name: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
      { name: "X-Frame-Options", value: "DENY" },
      { name: "X-Content-Type-Options", value: "nosniff" },
      { name: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
      { name: "Permissions-Policy", value: "geolocation=(), camera=(), microphone=()" },
    ],
  });
  assert.equal(strong.hostname, "127.0.0.1");
  assert.equal(strong.headers.length, 6);
});
