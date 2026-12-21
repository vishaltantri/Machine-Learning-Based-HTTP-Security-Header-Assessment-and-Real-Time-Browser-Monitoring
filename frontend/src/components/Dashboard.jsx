import { useEffect, useState } from "react";
import { getStats } from "../api.js";
import { classLabel } from "../format.js";
import { ErrorBox } from "./ui.jsx";

const HEADERS = [
  "Content-Security-Policy",
  "Strict-Transport-Security",
  "X-Frame-Options",
  "X-Content-Type-Options",
  "Referrer-Policy",
  "Permissions-Policy",
];

const GROUPS = [
  ["university", "Universities"],
  ["government", "Government"],
];

const FAILURE_REASONS = [
  ["dns", "DNS lookup"],
  ["timeout", "Timeout"],
  ["connection", "Connection"],
  ["tls", "TLS certificate"],
  ["bad_status", "Bad HTTP status"],
];

function percent(value) {
  const number = Number(value) || 0;
  return `${Math.round(number * 1000) / 10}%`;
}

function Stat({ label, value }) {
  return (
    <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
      <dt className="text-xs font-medium uppercase tracking-wide text-slate-500">
        {label}
      </dt>
      <dd className="mt-1 text-2xl font-bold text-slate-900">{value}</dd>
    </div>
  );
}

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let active = true;
    getStats()
      .then((data) => {
        if (active) setStats(data);
      })
      .catch((err) => {
        if (active) setError(err);
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h1 className="text-xl font-bold text-slate-900">Dashboard</h1>
        <p className="mt-1 text-sm text-slate-600">
          Saved report totals and mini study results. The study reports group
          totals only and does not rank named institutions.
        </p>
      </section>

      <ErrorBox error={error} />

      {!stats && !error ? (
        <p className="text-sm text-slate-600">Loading dashboard...</p>
      ) : null}

      {stats ? (
        <>
          <section
            aria-label="Mini study totals"
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
          >
            <h2 className="text-lg font-semibold text-slate-900">
              Mini study
            </h2>
            <dl className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Stat label="Total sites" value={stats.study.total_sites} />
              <Stat label="Scanned" value={stats.study.scanned} />
              <Stat label="Failed" value={stats.study.failed} />
            </dl>

            <div className="mt-5 grid grid-cols-1 gap-4 lg:grid-cols-2">
              {GROUPS.map(([key, label]) => {
                const group = stats.study.by_group[key];
                if (!group) return null;
                const reasons = group.failure_reasons || {};
                return (
                  <section
                    key={key}
                    aria-label={`${label} study totals`}
                    className="rounded-lg border border-slate-200 p-4"
                  >
                    <h3 className="text-base font-semibold text-slate-900">
                      {label}
                    </h3>
                    <dl className="mt-3 grid grid-cols-2 gap-2 text-sm">
                      <div>
                        <dt className="text-slate-500">Total sites</dt>
                        <dd className="font-semibold text-slate-900">
                          {group.total}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Scanned</dt>
                        <dd className="font-semibold text-slate-900">
                          {group.scanned}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Failed</dt>
                        <dd className="font-semibold text-slate-900">
                          {group.failed}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Average score</dt>
                        <dd className="font-semibold text-slate-900">
                          {group.average_score === null
                            ? "No score"
                            : group.average_score}
                        </dd>
                      </div>
                    </dl>

                    <div className="mt-3">
                      <h4 className="text-sm font-medium text-slate-700">
                        Classes
                      </h4>
                      <ul className="mt-1 space-y-1 text-sm text-slate-700">
                        {["good", "needs_review", "weak"].map((value) => (
                          <li key={value} className="flex justify-between">
                            <span>{classLabel(value)}</span>
                            <span className="font-semibold">
                              {group.by_class?.[value] ?? 0}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="mt-3">
                      <h4 className="text-sm font-medium text-slate-700">
                        Failures by reason
                      </h4>
                      <ul className="mt-1 space-y-1 text-sm text-slate-700">
                        {FAILURE_REASONS.map(([reasonKey, reasonLabel]) => (
                          <li
                            key={reasonKey}
                            className="flex justify-between"
                          >
                            <span>{reasonLabel}</span>
                            <span className="font-semibold">
                              {reasons[reasonKey] ?? 0}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </section>
                );
              })}
            </div>
          </section>

          <section
            aria-label="Header presence in study scans"
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
          >
            <h2 className="text-lg font-semibold text-slate-900">
              Header presence in study scans
            </h2>
            <div className="mt-3 overflow-x-auto">
              <table className="min-w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-600">
                    <th className="py-2 pr-4 font-medium">Header</th>
                    <th className="py-2 font-medium">Present</th>
                  </tr>
                </thead>
                <tbody>
                  {HEADERS.map((header) => (
                    <tr key={header} className="border-b border-slate-100">
                      <td className="py-2 pr-4 font-mono text-xs text-slate-800">
                        {header}
                      </td>
                      <td className="py-2 text-slate-900">
                        {percent(stats.header_presence?.[header])}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section
            aria-label="Dataset totals"
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
          >
            <h2 className="text-lg font-semibold text-slate-900">Datasets</h2>
            <dl className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Stat label="DirFast rows" value={stats.dataset.dirfast.rows} />
              <Stat label="CoreSec rows" value={stats.dataset.coresec.rows} />
              <Stat
                label="Unique domains"
                value={stats.dataset.unique_domains}
              />
            </dl>
            <p className="mt-2 text-xs text-slate-500">
              Unique domains counts a domain once when it appears in both
              datasets.
            </p>
          </section>

          <section
            aria-label="Saved report totals"
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
          >
            <h2 className="text-lg font-semibold text-slate-900">
              Saved reports
            </h2>
            <dl className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-4">
              <Stat label="Total" value={stats.assessments.total} />
              <Stat label="URL scans" value={stats.assessments.by_source.scan} />
              <Stat
                label="Manual checks"
                value={stats.assessments.by_source.manual}
              />
              <Stat
                label="Average score"
                value={
                  stats.assessments.average_score === null
                    ? "No score"
                    : stats.assessments.average_score
                }
              />
            </dl>
            <ul className="mt-3 flex flex-wrap gap-4 text-sm text-slate-700">
              {["good", "needs_review", "weak"].map((value) => (
                <li key={value}>
                  {classLabel(value)}:{" "}
                  <span className="font-semibold">
                    {stats.assessments.by_class?.[value] ?? 0}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        </>
      ) : null}
    </div>
  );
}
