import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import Analyzer from "../components/Analyzer.jsx";
import Compare from "../components/Compare.jsx";
import ReportView from "../components/ReportView.jsx";
import { findingsDiff, parseHeadersText } from "../format.js";

const report = {
  id: 7,
  created_at: "2026-12-21T12:00:00Z",
  source: "scan",
  hostname: "example.com",
  score: 70,
  class: "good",
  findings: [
    {
      id: "csp.missing",
      header: "Content-Security-Policy",
      severity: "high",
      points_lost: 30,
      message: "CSP <script>alert(1)</script>",
      reason: "Reason <img src=x onerror=alert(1)>",
      fix: {
        nginx: 'add_header Content-Security-Policy "default-src \'self\'" always;',
        apache: 'Header always set Content-Security-Policy "default-src \'self\'"',
        express: 'app.use(helmet.contentSecurityPolicy());',
        warning: "Test a new CSP in report-only mode first.",
      },
    },
  ],
  cookies: [
    {
      name: "<b>session</b>",
      secure: true,
      http_only: false,
      same_site: null,
      findings: ["missing_http_only", "missing_same_site"],
    },
  ],
  redirects: [
    {
      hop: 1,
      scheme: "http",
      host: "example.com",
      port: 80,
      status: 301,
      location_scheme: "https",
      location_host: "example.com",
    },
    {
      hop: 2,
      scheme: "https",
      host: "example.com",
      port: 443,
      status: 200,
      location_scheme: null,
      location_host: null,
    },
  ],
  tls: {
    version: "TLSv1.3",
    issuer: "Let's Encrypt",
    subject: "example.com",
    valid_from: "2026-11-01T00:00:00Z",
    valid_until: "2027-01-30T00:00:00Z",
    days_until_expiry: 40,
  },
};

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  };
}

beforeEach(() => {
  window.localStorage.clear();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText: vi.fn().mockResolvedValue(undefined) },
    configurable: true,
  });
});

describe("parseHeadersText", () => {
  it("parses lines, keeps repeated headers and ignores status lines", () => {
    const parsed = parseHeadersText(
      [
        "HTTP/1.1 200 OK",
        "Content-Security-Policy: default-src 'self'",
        "",
        "Set-Cookie: a=b",
        "set-cookie: c=d; Secure",
        "Content-Security-Policy: frame-ancestors 'none'",
      ].join("\r\n"),
    );
    expect(parsed).toEqual([
      ["Content-Security-Policy", "default-src 'self'"],
      ["Set-Cookie", "a=b"],
      ["set-cookie", "c=d; Secure"],
      ["Content-Security-Policy", "frame-ancestors 'none'"],
    ]);
  });

  it("handles colons in values and rejects lines with no colon", () => {
    expect(parseHeadersText("Referrer-Policy: strict-origin-when-cross-origin")).toEqual([
      ["Referrer-Policy", "strict-origin-when-cross-origin"],
    ]);
    expect(parseHeadersText("Content-Security-Policy: default-src https://example.com")).toEqual([
      ["Content-Security-Policy", "default-src https://example.com"],
    ]);
    expect(() => parseHeadersText("X-Frame-Options DENY")).toThrow(/Line 1 has no colon/);
  });
});

describe("findingsDiff", () => {
  it("lists fixed, remaining and new findings by id", () => {
    const before = [{ id: "a" }, { id: "b" }];
    const after = [{ id: "b" }, { id: "c" }];
    const diff = findingsDiff(before, after);
    expect(diff.fixed.map((f) => f.id)).toEqual(["a"]);
    expect(diff.remaining.map((f) => f.id)).toEqual(["b"]);
    expect(diff.added.map((f) => f.id)).toEqual(["c"]);
  });
});

describe("ReportView", () => {
  it("shows API score, findings, redirects, TLS and cookie flags as plain text", () => {
    const { container } = render(<ReportView report={report} />);
    expect(screen.getByText("70")).toBeTruthy();
    expect(screen.getAllByText("Good").length).toBeGreaterThan(0);
    expect(screen.getByText(/Hop 1:/)).toBeTruthy();
    expect(screen.getByText(/TLSv1\.3/)).toBeTruthy();
    expect(screen.getByText(/Let's Encrypt/)).toBeTruthy();
    expect(screen.getByText("Add HttpOnly, Add SameSite")).toBeTruthy();

    // Untrusted text must render as text, not HTML elements.
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(
      screen.getByText((content) => content.includes("CSP <script>alert(1)</script>")),
    ).toBeTruthy();
  });

  it("copies a fix snippet with the copy button", async () => {
    render(<ReportView report={report} />);
    fireEvent.click(screen.getByRole("button", { name: "Copy Nginx snippet" }));
    await waitFor(() => {
      expect(navigator.clipboard.writeText).toHaveBeenCalledWith(report.findings[0].fix.nginx);
    });
  });
});

describe("Analyzer", () => {
  it("sends pasted headers to POST /analyze and shows the API score", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(report));
    vi.stubGlobal("fetch", fetchMock);
    render(<Analyzer />);

    fireEvent.click(screen.getByRole("button", { name: "Paste headers" }));
    fireEvent.change(screen.getByLabelText("Hostname (optional)"), {
      target: { value: "example.com" },
    });
    fireEvent.change(screen.getByLabelText("Response headers"), {
      target: {
        value: "X-Frame-Options: DENY\nContent-Security-Policy: default-src 'self'",
      },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add cookie" }));
    fireEvent.change(screen.getByLabelText("Cookie 1 name"), {
      target: { value: "session" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze headers" }));

    await waitFor(() => expect(screen.getByText("70")).toBeTruthy());
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, options] = fetchMock.mock.calls[0];
    expect(url).toBe("http://127.0.0.1:8000/analyze");
    expect(options.method).toBe("POST");
    expect(JSON.parse(options.body)).toEqual({
      source: "manual",
      hostname: "example.com",
      headers: [
        ["X-Frame-Options", "DENY"],
        ["Content-Security-Policy", "default-src 'self'"],
      ],
      cookies: [
        { name: "session", secure: false, http_only: false, same_site: null },
      ],
    });
  });

  it("shows API errors clearly", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse(
          {
            error: {
              code: "blocked_address",
              message: "The address is not a public address.",
            },
          },
          403,
        ),
      ),
    );
    render(<Analyzer />);
    fireEvent.change(screen.getByLabelText("Website URL or hostname"), {
      target: { value: "http://10.0.0.1/" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan URL" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("The address is not a public address.");
    expect(alert.textContent).toContain("blocked_address");
    expect(alert.textContent).toContain("HTTP 403");
  });

  it("rejects malformed pasted header lines before calling the API", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    render(<Analyzer />);
    fireEvent.click(screen.getByRole("button", { name: "Paste headers" }));
    fireEvent.change(screen.getByLabelText("Response headers"), {
      target: { value: "X-Frame-Options DENY" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze headers" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain('Line 1 has no colon. Use "Name: value".');
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("Compare", () => {
  it("compares the weak and strong demo reports by API ids", async () => {
    const weak = {
      ...report,
      id: 1,
      hostname: "127.0.0.1",
      score: 0,
      class: "weak",
      findings: [
        {
          id: "csp.missing",
          header: "Content-Security-Policy",
          severity: "high",
          points_lost: 30,
          message: "Content-Security-Policy is missing.",
          reason: "Reason.",
          fix: { warning: "Test first." },
        },
      ],
    };
    const strong = {
      ...report,
      id: 2,
      hostname: "127.0.0.1",
      score: 100,
      class: "good",
      findings: [],
    };
    vi.stubGlobal(
      "fetch",
      vi.fn((url) =>
        Promise.resolve(
          jsonResponse(url.endsWith("/assessments/1") ? weak : strong),
        ),
      ),
    );
    render(<Compare />);
    fireEvent.change(screen.getByLabelText("Before report ID"), {
      target: { value: "1" },
    });
    fireEvent.change(screen.getByLabelText("After report ID"), {
      target: { value: "2" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Compare saved reports" }));

    await screen.findByText(/Fixed in after \(1\)/);
    expect(screen.getByText(/Before 0 . After 100 points \(change: \+100\)/)).toBeTruthy();
    expect(screen.getByText(/weak . good/)).toBeTruthy();
  });
});
