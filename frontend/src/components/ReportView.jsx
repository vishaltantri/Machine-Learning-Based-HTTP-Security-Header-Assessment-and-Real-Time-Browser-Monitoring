import { ClassBadge, CopyButton } from "./ui.jsx";
import { cookieFlagLabel, sourceLabel } from "../format.js";

function CodeBlock({ title, code }) {
  return (
    <div className="print-avoid-break rounded-lg border border-slate-200 bg-slate-50 p-3">
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
          {title}
        </span>
        <CopyButton text={code} label={title} />
      </div>
      <pre className="overflow-x-auto whitespace-pre-wrap break-words font-mono text-xs text-slate-800">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function FindingCard({ finding }) {
  const severityStyles = {
    high: "bg-red-100 text-red-900",
    medium: "bg-amber-100 text-amber-900",
    low: "bg-slate-200 text-slate-800",
  };
  const fix = finding.fix || {};
  return (
    <article className="print-avoid-break rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-base font-semibold text-slate-900">{finding.header}</h3>
        <span
          className={`rounded px-2 py-0.5 text-xs font-semibold uppercase ${
            severityStyles[finding.severity] || "bg-slate-200 text-slate-800"
          }`}
        >
          {finding.severity}
        </span>
        <span className="text-sm text-slate-600">
          {finding.points_lost} points lost
        </span>
      </div>
      <p className="mt-2 font-medium text-slate-900">{finding.message}</p>
      <p className="mt-1 text-sm text-slate-700">{finding.reason}</p>
      <p className="mt-2 text-xs text-slate-500">Finding id: {finding.id}</p>
      <div className="mt-3 grid gap-3 lg:grid-cols-3">
        <CodeBlock title="Nginx" code={fix.nginx || ""} />
        <CodeBlock title="Apache" code={fix.apache || ""} />
        <CodeBlock title="Express" code={fix.express || ""} />
      </div>
      {fix.warning ? (
        <p className="mt-3 rounded-md border border-amber-300 bg-amber-50 p-2 text-sm text-amber-900">
          Warning: {fix.warning}
        </p>
      ) : null}
    </article>
  );
}

function CookiesSection({ cookies }) {
  return (
    <section className="print-avoid-break rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <h2 className="text-lg font-semibold text-slate-900">Cookie flags</h2>
      <p className="mt-1 text-sm text-slate-600">
        Only names and flags are shown. Cookie values are never sent or stored.
      </p>
      {cookies.length === 0 ? (
        <p className="mt-3 text-sm text-slate-600">No cookies in this report.</p>
      ) : (
        <div className="mt-3 overflow-x-auto">
          <table className="min-w-full text-left text-sm">
            <thead className="border-b border-slate-200 text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-4">Name</th>
                <th className="py-2 pr-4">Secure</th>
                <th className="py-2 pr-4">HttpOnly</th>
                <th className="py-2 pr-4">SameSite</th>
                <th className="py-2">Flags to add</th>
              </tr>
            </thead>
            <tbody>
              {cookies.map((cookie, index) => (
                <tr
                  key={`${cookie.name}-${index}`}
                  className="border-b border-slate-100"
                >
                  <td className="py-2 pr-4 font-mono text-slate-900">
                    {cookie.name}
                  </td>
                  <td className="py-2 pr-4">{cookie.secure ? "Yes" : "No"}</td>
                  <td className="py-2 pr-4">{cookie.http_only ? "Yes" : "No"}</td>
                  <td className="py-2 pr-4">{cookie.same_site || "Not set"}</td>
                  <td className="py-2">
                    {cookie.findings && cookie.findings.length > 0
                      ? cookie.findings.map(cookieFlagLabel).join(", ")
                      : "None"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function RedirectsSection({ redirects }) {
  return (
    <section className="print-avoid-break rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <h2 className="text-lg font-semibold text-slate-900">Redirect chain</h2>
      {redirects.length === 0 ? (
        <p className="mt-3 text-sm text-slate-600">
          No redirect data. Manual checks do not fetch a website.
        </p>
      ) : (
        <ol className="mt-3 space-y-2">
          {redirects.map((hop) => (
            <li
              key={hop.hop}
              className="rounded-md border border-slate-200 bg-slate-50 p-3 text-sm"
            >
              <span className="font-semibold">Hop {hop.hop}:</span>{" "}
              <span className="font-mono">
                {hop.scheme}://{hop.host}:{hop.port}
              </span>{" "}
              <span className="text-slate-600">returned {hop.status}</span>
              {hop.location_host ? (
                <>
                  {" "}
                  <span aria-hidden="true">&rarr;</span>{" "}
                  <span className="font-mono">
                    {hop.location_scheme || "?"}://{hop.location_host}
                  </span>
                </>
              ) : (
                <span className="text-slate-600"> (final response)</span>
              )}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function TlsSection({ tls }) {
  return (
    <section className="print-avoid-break rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <h2 className="text-lg font-semibold text-slate-900">TLS details</h2>
      {!tls ? (
        <p className="mt-3 text-sm text-slate-600">
          No TLS data. Manual checks and plain HTTP scans have no certificate
          details.
        </p>
      ) : (
        <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-2">
          <div>
            <dt className="text-slate-500">Version</dt>
            <dd className="font-mono text-slate-900">{tls.version}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Issuer</dt>
            <dd className="text-slate-900">{tls.issuer}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Subject</dt>
            <dd className="text-slate-900">{tls.subject}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Days until expiry</dt>
            <dd className="text-slate-900">{tls.days_until_expiry}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Valid from</dt>
            <dd className="font-mono text-slate-900">{tls.valid_from}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Valid until</dt>
            <dd className="font-mono text-slate-900">{tls.valid_until}</dd>
          </div>
        </dl>
      )}
    </section>
  );
}

export default function ReportView({ report, showPrintLink = true }) {
  if (!report) {
    return null;
  }
  return (
    <div className="space-y-4">
      <section className="print-avoid-break rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="text-sm text-slate-500">
              {report.id === null
                ? "Not saved"
                : `Report #${report.id}`}
              {" · "}
              {sourceLabel(report.source)}
            </p>
            <h2 className="mt-1 text-2xl font-bold text-slate-900">
              {report.hostname || "No hostname"}
            </h2>
            <p className="mt-1 text-sm text-slate-600">{report.created_at}</p>
          </div>
          <div className="text-right">
            <p className="text-5xl font-bold text-slate-900">{report.score}</p>
            <p className="text-xs uppercase tracking-wide text-slate-500">
              Score out of 100
            </p>
            <div className="mt-2">
              <ClassBadge value={report.class} />
            </div>
            {showPrintLink && typeof report.id === "number" ? (
              <a
                href={`#/report/${report.id}`}
                className="no-print mt-3 inline-block rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700"
              >
                Open printable report
              </a>
            ) : null}
          </div>
        </div>
      </section>

      <section className="space-y-3">
        <h2 className="text-lg font-semibold text-slate-900">
          Findings ({report.findings.length})
        </h2>
        {report.findings.length === 0 ? (
          <p className="rounded-xl border border-green-200 bg-green-50 p-4 text-sm text-green-900">
            No findings. All checks passed.
          </p>
        ) : (
          report.findings.map((finding, index) => (
            <FindingCard key={`${finding.id}-${index}`} finding={finding} />
          ))
        )}
      </section>

      <CookiesSection cookies={report.cookies || []} />
      <RedirectsSection redirects={report.redirects || []} />
      <TlsSection tls={report.tls} />
    </div>
  );
}
