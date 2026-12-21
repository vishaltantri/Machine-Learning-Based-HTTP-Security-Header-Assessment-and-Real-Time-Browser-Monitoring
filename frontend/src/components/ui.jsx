import { useState } from "react";
import { classLabel } from "../format.js";

export function ErrorBox({ error }) {
  if (!error) {
    return null;
  }
  return (
    <div
      role="alert"
      className="rounded-lg border border-red-300 bg-red-50 p-4 text-red-900"
    >
      <p className="font-semibold">Request failed</p>
      <p className="mt-1">{error.message}</p>
      <p className="mt-1 text-sm text-red-700">
        Code: {error.code}
        {error.status ? ` (HTTP ${error.status})` : ""}
      </p>
    </div>
  );
}

export function ClassBadge({ value }) {
  const styles = {
    good: "bg-green-100 text-green-900 border-green-300",
    needs_review: "bg-amber-100 text-amber-900 border-amber-300",
    weak: "bg-red-100 text-red-900 border-red-300",
  };
  return (
    <span
      className={`inline-block rounded-full border px-3 py-1 text-sm font-semibold ${
        styles[value] || "border-slate-300 bg-slate-100 text-slate-800"
      }`}
    >
      {classLabel(value)}
    </span>
  );
}

export function CopyButton({ text, label = "Copy" }) {
  const [state, setState] = useState("idle");

  async function handleCopy() {
    try {
      if (!navigator.clipboard || !navigator.clipboard.writeText) {
        throw new Error("Clipboard is not available.");
      }
      await navigator.clipboard.writeText(text);
      setState("copied");
      window.setTimeout(() => setState("idle"), 1500);
    } catch {
      setState("failed");
      window.setTimeout(() => setState("idle"), 2000);
    }
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label={`Copy ${label} snippet`}
      className="no-print rounded-md border border-slate-300 bg-white px-3 py-1 text-sm font-medium text-slate-700 hover:bg-slate-100"
    >
      {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : `Copy ${label}`}
    </button>
  );
}
