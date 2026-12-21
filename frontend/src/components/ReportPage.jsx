import { useEffect, useState } from "react";
import { getAssessment } from "../api.js";
import { ErrorBox } from "./ui.jsx";
import ReportView from "./ReportView.jsx";

export default function ReportPage({ id }) {
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setReport(null);
    setError(null);
    setLoading(true);
    getAssessment(id)
      .then((result) => {
        if (!cancelled) {
          setReport(result);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [id]);

  return (
    <div className="space-y-4">
      <div className="no-print flex flex-wrap items-center justify-between gap-2">
        <a href="#/analyze" className="text-sm font-medium text-slate-700 hover:underline">
          Back to analyzer
        </a>
        <button
          type="button"
          onClick={() => window.print()}
          disabled={!report}
          className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
        >
          Print report
        </button>
      </div>
      <p className="text-xs text-slate-500">
        Printable report page for saved assessment #{id}.
      </p>
      <ErrorBox error={error} />
      {loading ? <p className="text-sm text-slate-600">Loading report...</p> : null}
      {report ? <ReportView report={report} showPrintLink={false} /> : null}
    </div>
  );
}
