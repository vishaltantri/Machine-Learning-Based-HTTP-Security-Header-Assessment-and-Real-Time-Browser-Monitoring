import { useState } from "react";
import { analyzeHeaders, scanUrl } from "../api.js";
import { parseHeadersText } from "../format.js";
import { rememberReport } from "../storage.js";
import { ErrorBox } from "./ui.jsx";
import ReportView from "./ReportView.jsx";

const HEADER_PLACEHOLDER = `Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: geolocation=(), camera=(), microphone=()
Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'`;

const EMPTY_COOKIE = {
  name: "",
  secure: false,
  http_only: false,
  same_site: "",
};

export default function Analyzer() {
  const [mode, setMode] = useState("url");
  const [url, setUrl] = useState("");
  const [hostname, setHostname] = useState("");
  const [headersText, setHeadersText] = useState("");
  const [cookies, setCookies] = useState([]);
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  function updateCookie(index, field, value) {
    setCookies((current) =>
      current.map((cookie, i) =>
        i === index ? { ...cookie, [field]: value } : cookie,
      ),
    );
  }

  async function handleUrlScan(event) {
    event.preventDefault();
    setError(null);
    setReport(null);
    setLoading(true);
    try {
      const result = await scanUrl(url);
      rememberReport(result);
      setReport(result);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }

  async function handleManualAnalyze(event) {
    event.preventDefault();
    setError(null);
    setReport(null);
    let headers;
    try {
      headers = parseHeadersText(headersText);
    } catch (err) {
      setError({ code: "invalid_headers", message: err.message });
      return;
    }
    const cookiePayload = cookies
      .filter((cookie) => cookie.name.trim())
      .map((cookie) => ({
        name: cookie.name.trim(),
        secure: cookie.secure,
        http_only: cookie.http_only,
        same_site: cookie.same_site || null,
      }));
    setLoading(true);
    try {
      const result = await analyzeHeaders({
        hostname: hostname.trim(),
        headers,
        cookies: cookiePayload,
      });
      rememberReport(result);
      setReport(result);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }

  const tabClass = (value) =>
    `rounded-md px-4 py-2 text-sm font-medium ${
      mode === value
        ? "bg-slate-900 text-white"
        : "bg-white text-slate-700 hover:bg-slate-100"
    }`;

  return (
    <div className="space-y-6">
      <section className="no-print rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h1 className="text-xl font-bold text-slate-900">Analyzer</h1>
        <p className="mt-1 text-sm text-slate-600">
          Scan a URL to fetch headers, redirects, TLS and cookie flags. Or paste
          response headers to check them directly.
        </p>

        <div className="mt-4 flex gap-2">
          <button
            type="button"
            className={tabClass("url")}
            onClick={() => setMode("url")}
          >
            Scan a URL
          </button>
          <button
            type="button"
            className={tabClass("manual")}
            onClick={() => setMode("manual")}
          >
            Paste headers
          </button>
        </div>

        {mode === "url" ? (
          <form onSubmit={handleUrlScan} className="mt-4 space-y-3">
            <div>
              <label
                htmlFor="scan-url"
                className="block text-sm font-medium text-slate-700"
              >
                Website URL or hostname
              </label>
              <input
                id="scan-url"
                type="text"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                placeholder="example.com or http://example.com"
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-slate-900 focus:border-slate-500 focus:outline-none"
                required
              />
              <p className="mt-1 text-xs text-slate-500">
                The server fetches the site. Only the hostname is saved. Paths
                and query strings are ignored.
              </p>
            </div>
            <button
              type="submit"
              disabled={loading}
              className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
            >
              {loading ? "Scanning..." : "Scan URL"}
            </button>
          </form>
        ) : (
          <form onSubmit={handleManualAnalyze} className="mt-4 space-y-3">
            <div>
              <label
                htmlFor="manual-hostname"
                className="block text-sm font-medium text-slate-700"
              >
                Hostname (optional)
              </label>
              <input
                id="manual-hostname"
                type="text"
                value={hostname}
                onChange={(event) => setHostname(event.target.value)}
                placeholder="example.com"
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor="manual-headers"
                className="block text-sm font-medium text-slate-700"
              >
                Response headers
              </label>
              <textarea
                id="manual-headers"
                value={headersText}
                onChange={(event) => setHeadersText(event.target.value)}
                rows={8}
                placeholder={HEADER_PLACEHOLDER}
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
              <p className="mt-1 text-xs text-slate-500">
                One header per line as Name: value. Repeated names are allowed.
                Header text is shown as plain text, never as HTML.
              </p>
            </div>

            <div>
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium text-slate-700">
                  Cookie flags (optional)
                </span>
                <button
                  type="button"
                  onClick={() => setCookies((current) => [...current, { ...EMPTY_COOKIE }])}
                  className="rounded-md border border-slate-300 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
                >
                  Add cookie
                </button>
              </div>
              {cookies.length === 0 ? (
                <p className="mt-1 text-xs text-slate-500">
                  Add cookie names and flags only. Never paste cookie values.
                </p>
              ) : (
                <div className="mt-2 space-y-2">
                  {cookies.map((cookie, index) => (
                    <div
                      key={index}
                      className="flex flex-wrap items-center gap-2 rounded-md border border-slate-200 p-2"
                    >
                      <input
                        aria-label={`Cookie ${index + 1} name`}
                        type="text"
                        value={cookie.name}
                        onChange={(event) =>
                          updateCookie(index, "name", event.target.value)
                        }
                        placeholder="session"
                        className="w-36 rounded-md border border-slate-300 px-2 py-1 text-sm"
                      />
                      <label className="flex items-center gap-1 text-sm">
                        <input
                          type="checkbox"
                          checked={cookie.secure}
                          onChange={(event) =>
                            updateCookie(index, "secure", event.target.checked)
                          }
                        />
                        Secure
                      </label>
                      <label className="flex items-center gap-1 text-sm">
                        <input
                          type="checkbox"
                          checked={cookie.http_only}
                          onChange={(event) =>
                            updateCookie(index, "http_only", event.target.checked)
                          }
                        />
                        HttpOnly
                      </label>
                      <select
                        aria-label={`Cookie ${index + 1} SameSite`}
                        value={cookie.same_site}
                        onChange={(event) =>
                          updateCookie(index, "same_site", event.target.value)
                        }
                        className="rounded-md border border-slate-300 px-2 py-1 text-sm"
                      >
                        <option value="">SameSite not set</option>
                        <option value="Lax">Lax</option>
                        <option value="Strict">Strict</option>
                        <option value="None">None</option>
                      </select>
                      <button
                        type="button"
                        onClick={() =>
                          setCookies((current) =>
                            current.filter((_, i) => i !== index),
                          )
                        }
                        className="rounded-md border border-red-300 px-2 py-1 text-xs font-medium text-red-700 hover:bg-red-50"
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <button
              type="submit"
              disabled={loading}
              className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
            >
              {loading ? "Analyzing..." : "Analyze headers"}
            </button>
          </form>
        )}
      </section>

      <ErrorBox error={error} />

      {report ? <ReportView report={report} /> : null}
    </div>
  );
}
