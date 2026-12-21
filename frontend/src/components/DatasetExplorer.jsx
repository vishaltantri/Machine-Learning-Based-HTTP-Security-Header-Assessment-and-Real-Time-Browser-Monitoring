import { useEffect, useState } from "react";
import { getDataset } from "../api.js";
import { classLabel } from "../format.js";
import { ErrorBox } from "./ui.jsx";

const PAGE_SIZE = 50;

const HEADERS = [
  "Content-Security-Policy",
  "Strict-Transport-Security",
  "X-Frame-Options",
  "X-Content-Type-Options",
  "Referrer-Policy",
  "Permissions-Policy",
];

const SOURCE_LABELS = {
  dirfast: "DirFast",
  coresec: "CoreSec",
};

export default function DatasetExplorer() {
  const [source, setSource] = useState("");
  const [scoreClass, setScoreClass] = useState("");
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    getDataset({
      source: source || undefined,
      class: scoreClass || undefined,
      limit: PAGE_SIZE,
      offset,
    })
      .then((result) => {
        if (active) setData(result);
      })
      .catch((err) => {
        if (active) setError(err);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [source, scoreClass, offset]);

  const total = data?.total ?? 0;
  const start = total === 0 ? 0 : offset + 1;
  const end = Math.min(offset + (data?.items?.length ?? 0), total);

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h1 className="text-xl font-bold text-slate-900">Dataset Explorer</h1>
        <p className="mt-1 text-sm text-slate-600">
          Browse the filtered DirFast and CoreSec rows. Scores and classes come
          from the HeaderGuard API. Duplicate domains are shown once in the
          combined view.
        </p>

        <div className="mt-4 flex flex-wrap gap-4">
          <div>
            <label
              htmlFor="dataset-source"
              className="block text-sm font-medium text-slate-700"
            >
              Dataset
            </label>
            <select
              id="dataset-source"
              value={source}
              onChange={(event) => {
                setSource(event.target.value);
                setOffset(0);
              }}
              className="mt-1 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
            >
              <option value="">All datasets</option>
              <option value="dirfast">DirFast</option>
              <option value="coresec">CoreSec</option>
            </select>
          </div>
          <div>
            <label
              htmlFor="dataset-class"
              className="block text-sm font-medium text-slate-700"
            >
              Class
            </label>
            <select
              id="dataset-class"
              value={scoreClass}
              onChange={(event) => {
                setScoreClass(event.target.value);
                setOffset(0);
              }}
              className="mt-1 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
            >
              <option value="">All classes</option>
              <option value="good">Good</option>
              <option value="needs_review">Needs review</option>
              <option value="weak">Weak</option>
            </select>
          </div>
        </div>
      </section>

      <ErrorBox error={error} />

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-sm text-slate-700" role="status">
            {loading
              ? "Loading dataset rows..."
              : `Showing ${start} to ${end} of ${total} rows.`}
          </p>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={loading || offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              className="rounded-md border border-slate-300 px-3 py-1 text-sm font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={loading || offset + PAGE_SIZE >= total}
              onClick={() => setOffset(offset + PAGE_SIZE)}
              className="rounded-md border border-slate-300 px-3 py-1 text-sm font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
            >
              Next
            </button>
          </div>
        </div>

        {!loading && data && data.items.length === 0 ? (
          <p className="mt-4 text-sm text-slate-600">
            No dataset rows match these filters.
          </p>
        ) : null}

        {data && data.items.length > 0 ? (
          <div className="mt-4 overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-slate-600">
                  <th className="py-2 pr-4 font-medium">Domain</th>
                  <th className="py-2 pr-4 font-medium">Source</th>
                  <th className="py-2 pr-4 font-medium">Measured on</th>
                  <th className="py-2 pr-4 font-medium">Score</th>
                  <th className="py-2 pr-4 font-medium">Class</th>
                  <th className="py-2 pr-4 font-medium">Dataset grade</th>
                  <th className="py-2 font-medium">Headers</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((item) => (
                  <tr
                    key={`${item.source}:${item.domain}`}
                    className="border-b border-slate-100 align-top"
                  >
                    <td className="py-3 pr-4 font-mono text-xs text-slate-900">
                      {item.domain}
                    </td>
                    <td className="py-3 pr-4 text-slate-700">
                      {SOURCE_LABELS[item.source] || item.source}
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap text-slate-700">
                      {item.measured_on}
                    </td>
                    <td className="py-3 pr-4 font-semibold text-slate-900">
                      {item.score}
                    </td>
                    <td className="py-3 pr-4 text-slate-700">
                      {classLabel(item.class)}
                    </td>
                    <td className="py-3 pr-4 text-slate-700">
                      {item.dataset_grade || "None"}
                    </td>
                    <td className="max-w-xl py-3">
                      <ul className="space-y-1">
                        {HEADERS.map((header) => (
                          <li key={header} className="text-xs">
                            <span className="font-medium text-slate-600">
                              {header}:
                            </span>{" "}
                            <span className="break-all font-mono text-slate-800">
                              {item.headers?.[header] ?? "Missing"}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
    </div>
  );
}
