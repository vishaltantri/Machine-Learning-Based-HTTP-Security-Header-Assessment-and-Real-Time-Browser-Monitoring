import { useEffect, useState } from "react";
import { getAssessment } from "../api.js";
import { findingsDiff, sourceLabel } from "../format.js";
import { readRecent } from "../storage.js";
import { ClassBadge, ErrorBox } from "./ui.jsx";

function SummaryCard({ title, report }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
        {title}
      </p>
      <p className="mt-1 text-sm text-slate-600">
        {report.id === null ? "Not saved" : `Report #${report.id}`} ·{" "}
        {sourceLabel(report.source)}
      </p>
      <h2 className="mt-1 text-lg font-semibold text-slate-900">
        {report.hostname || "No hostname"}
      </h2>
      <p className="text-xs text-slate-500">{report.created_at}</p>
      <div className="mt-3 flex items-end gap-3">
        <span className="text-4xl font-bold text-slate-900">{report.score}</span>
        <ClassBadge value={report.class} />
      </div>
      <p className="mt-3 text-sm text-slate-600">
        {report.findings.length} findings · {(report.cookies || []).length}{" "}
        cookies · {(report.redirects || []).length} redirect hops
      </p>
    </div>
  );
}

function FindingList({ title, findings, emptyText }) {
  return (
    <div>
      <h3 className="text-sm font-semibold text-slate-900">
        {title} ({findings.length})
      </h3>
      {findings.length === 0 ? (
        <p className="mt-1 text-sm text-slate-600">{emptyText}</p>
      ) : (
        <ul className="mt-2 space-y-2">
          {findings.map((finding, index) => (
            <li
              key={`${finding.id}-${index}`}
              className="rounded-md border border-slate-200 bg-slate-50 p-2 text-sm"
            >
              <span className="font-medium text-slate-900">
                {finding.header}
              </span>
              {" · "}
              <span className="text-slate-700">{finding.message}</span>
              {" · "}
              <span className="text-slate-500">
                {finding.points_lost} points lost
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export default function Compare() {
  const [beforeId, setBeforeId] = useState("");
  const [afterId, setAfterId] = useState("");
  const [before, setBefore] = useState(null);
  const [after, setAfter] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [recent, setRecent] = useState([]);

  useEffect(() => {
    setRecent(readRecent());
  }, []);

  async function handleCompare(event) {
    event.preventDefault();
    setError(null);
    setBefore(null);
    setAfter(null);
    if (!/^\d+$/.test(beforeId.trim()) || !/^\d+$/.test(afterId.trim())) {
      setError({
        code: "invalid_report_id",
        message: "Enter two numeric report ids.",
      });
      return;
    }
    setLoading(true);
    try {
      const [beforeReport, afterReport] = await Promise.all([
        getAssessment(beforeId.trim()),
        getAssessment(afterId.trim()),
      ]);
      setBefore(beforeReport);
      setAfter(afterReport);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }

  const diff = before && after ? findingsDiff(before.findings, after.findings) : null;
  const scoreChange = before && after ? after.score - before.score : null;

  return (
    <div className="space-y-6">
      <section className="no-print rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h1 className="text-xl font-bold text-slate-900">Compare scans</h1>
        <p className="mt-1 text-sm text-slate-600">
          Compare two saved reports. Manual checks and URL scans are saved.
          Extension checks are not saved.
        </p>
        <form onSubmit={handleCompare} className="mt-4 flex flex-wrap items-end gap-3">
          <div>
            <label
              htmlFor="before-id"
              className="block text-sm font-medium text-slate-700"
            >
              Before report ID
            </label>
            <input
              id="before-id"
              list="recent-report-ids"
              value={beforeId}
              onChange={(event) => setBeforeId(event.target.value)}
              className="mt-1 w-40 rounded-md border border-slate-300 px-3 py-2 text-slate-900"
              required
            />
          </div>
          <div>
            <label
              htmlFor="after-id"
              className="block text-sm font-medium text-slate-700"
            >
              After report ID
            </label>
            <input
              id="after-id"
              list="recent-report-ids"
              value={afterId}
              onChange={(event) => setAfterId(event.target.value)}
              className="mt-1 w-40 rounded-md border border-slate-300 px-3 py-2 text-slate-900"
              required
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
          >
            {loading ? "Loading..." : "Compare saved reports"}
          </button>
        </form>
        <datalist id="recent-report-ids">
          {recent.map((item) => (
            <option key={item.id} value={item.id}>
              {`#${item.id} ${item.hostname || "No hostname"} · score ${item.score} · ${item.created_at}`}
            </option>
          ))}
        </datalist>
        {recent.length > 0 ? (
          <p className="mt-2 text-xs text-slate-500">
            Saved in this browser:{" "}
            {recent
              .map((item) => `#${item.id} (${item.hostname || "no hostname"}, score ${item.score})`)
              .join(", ")}
          </p>
        ) : null}
      </section>

      <ErrorBox error={error} />

      {before && after ? (
        <div className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <SummaryCard title="Before" report={before} />
            <SummaryCard title="After" report={after} />
          </div>

          <section className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
            <h2 className="text-lg font-semibold text-slate-900">
              Score change
            </h2>
            <p className="mt-2 text-slate-800">
              Before {before.score} → After {after.score} points (change:{" "}
              {scoreChange > 0 ? `+${scoreChange}` : scoreChange}). Class:{" "}
              {before.class} → {after.class}.
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Scores and classes come directly from the saved API reports.
            </p>
          </section>

          <section className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
            <h2 className="text-lg font-semibold text-slate-900">
              Finding changes
            </h2>
            <div className="mt-3 grid gap-4 lg:grid-cols-3">
              <FindingList
                title="Fixed in after"
                findings={diff.fixed}
                emptyText="No findings were fixed."
              />
              <FindingList
                title="Still present"
                findings={diff.remaining}
                emptyText="No findings remain from before."
              />
              <FindingList
                title="New in after"
                findings={diff.added}
                emptyText="No new findings."
              />
            </div>
          </section>
        </div>
      ) : null}
    </div>
  );
}
