import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import Dashboard from "../components/Dashboard.jsx";
import DatasetExplorer from "../components/DatasetExplorer.jsx";

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  };
}

const stats = {
  assessments: {
    total: 67,
    by_source: { scan: 64, manual: 3 },
    by_class: { good: 12, needs_review: 21, weak: 34 },
    average_score: 48.2,
  },
  header_presence: {
    "Content-Security-Policy": 0.5,
    "Strict-Transport-Security": 0.75,
    "X-Frame-Options": 0.4,
    "X-Content-Type-Options": 0.9,
    "Referrer-Policy": 0.6,
    "Permissions-Policy": 0.1,
  },
  study: {
    total_sites: 60,
    scanned: 57,
    failed: 3,
    by_group: {
      university: {
        total: 30,
        scanned: 29,
        failed: 1,
        average_score: 42.3,
        by_class: { good: 2, needs_review: 10, weak: 17 },
        failure_reasons: {
          dns: 0,
          timeout: 1,
          connection: 0,
          tls: 0,
          bad_status: 0,
        },
      },
      government: {
        total: 30,
        scanned: 28,
        failed: 2,
        average_score: 51.0,
        by_class: { good: 5, needs_review: 12, weak: 11 },
        failure_reasons: {
          dns: 1,
          timeout: 0,
          connection: 0,
          tls: 1,
          bad_status: 0,
        },
      },
    },
  },
  dataset: {
    dirfast: { rows: 370 },
    coresec: { rows: 526 },
    unique_domains: 789,
  },
};

const datasetPage = {
  total: 2,
  limit: 50,
  offset: 0,
  items: [
    {
      domain: "example.edu",
      source: "dirfast",
      measured_on: "2026-12-20",
      score: 45,
      class: "needs_review",
      dataset_grade: "B",
      headers: {
        "Content-Security-Policy": null,
        "Strict-Transport-Security": "max-age=86400",
        "X-Frame-Options": "SAMEORIGIN",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": null,
      },
    },
    {
      domain: "example.gov.in",
      source: "coresec",
      measured_on: "2026-12-14",
      score: 25,
      class: "weak",
      dataset_grade: null,
      headers: {
        "Content-Security-Policy": null,
        "Strict-Transport-Security": null,
        "X-Frame-Options": "SAMEORIGIN",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": null,
        "Permissions-Policy": null,
      },
    },
  ],
};

beforeEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("Dashboard", () => {
  it("shows group totals, failure counts by reason and header presence from /stats", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(stats));
    vi.stubGlobal("fetch", fetchMock);
    render(<Dashboard />);

    const universities = await screen.findByRole("region", {
      name: "Universities study totals",
    });
    expect(fetchMock.mock.calls[0][0]).toBe("http://127.0.0.1:8000/stats");
    expect(within(universities).getByText("42.3")).toBeTruthy();
    expect(within(universities).getByText("Needs review")).toBeTruthy();
    expect(
      within(universities).getByText("Timeout").closest("li").textContent,
    ).toContain("1");

    const government = screen.getByRole("region", {
      name: "Government study totals",
    });
    expect(within(government).getByText("51")).toBeTruthy();
    expect(
      within(government).getByText("DNS lookup").closest("li").textContent,
    ).toContain("1");
    expect(
      within(government).getByText("TLS certificate").closest("li").textContent,
    ).toContain("1");

    const datasets = screen.getByRole("region", { name: "Dataset totals" });
    expect(within(datasets).getByText("789")).toBeTruthy();
    expect(screen.getAllByText("50%").length).toBeGreaterThan(0);
  });
});

describe("DatasetExplorer", () => {
  it("loads paged rows from /dataset and sends filters to the API", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(datasetPage));
    vi.stubGlobal("fetch", fetchMock);
    render(<DatasetExplorer />);

    await screen.findByText("example.edu");
    expect(fetchMock.mock.calls[0][0]).toBe(
      "http://127.0.0.1:8000/dataset?limit=50&offset=0",
    );
    expect(screen.getByText("max-age=86400")).toBeTruthy();
    expect(screen.getAllByText("Missing").length).toBeGreaterThan(0);
    expect(screen.getByText("Showing 1 to 2 of 2 rows.")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Dataset"), {
      target: { value: "dirfast" },
    });
    fireEvent.change(screen.getByLabelText("Class"), {
      target: { value: "good" },
    });

    await waitFor(() => {
      expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(3);
    });
    const lastCall =
      fetchMock.mock.calls[fetchMock.mock.calls.length - 1][0];
    expect(lastCall).toContain("source=dirfast");
    expect(lastCall).toContain("class=good");
    expect(lastCall).toContain("limit=50");
    expect(lastCall).toContain("offset=0");
  });
});
