import { useEffect, useState } from "react";
import Analyzer from "./components/Analyzer.jsx";
import Compare from "./components/Compare.jsx";
import ReportPage from "./components/ReportPage.jsx";

function parseRoute(hash) {
  const clean = (hash || "").replace(/^#/, "") || "/analyze";
  const reportMatch = clean.match(/^\/report\/(\d+)$/);
  if (reportMatch) {
    return { page: "report", id: reportMatch[1] };
  }
  if (clean === "/compare") {
    return { page: "compare" };
  }
  return { page: "analyze" };
}

export default function App() {
  const [route, setRoute] = useState(() => parseRoute(window.location.hash));

  useEffect(() => {
    const onHashChange = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const navClass = (active) =>
    `rounded-md px-3 py-1.5 text-sm font-medium ${
      active
        ? "bg-slate-900 text-white"
        : "text-slate-700 hover:bg-slate-200"
    }`;

  return (
    <div className="min-h-screen bg-slate-100 text-slate-900">
      <header className="no-print border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <a href="#/analyze" className="text-lg font-bold text-slate-900">
            HeaderGuard
          </a>
          <nav className="flex gap-2" aria-label="Main">
            <a
              href="#/analyze"
              className={navClass(route.page === "analyze")}
              aria-current={route.page === "analyze" ? "page" : undefined}
            >
              Analyzer
            </a>
            <a
              href="#/compare"
              className={navClass(route.page === "compare")}
              aria-current={route.page === "compare" ? "page" : undefined}
            >
              Compare
            </a>
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-4 py-6">
        {route.page === "compare" ? <Compare /> : null}
        {route.page === "report" ? <ReportPage id={route.id} /> : null}
        {route.page === "analyze" ? <Analyzer /> : null}
      </main>
    </div>
  );
}
