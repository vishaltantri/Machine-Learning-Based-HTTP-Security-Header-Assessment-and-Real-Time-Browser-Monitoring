import csv
import json
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from backend import fetcher
from backend.db import Database
from backend.main import create_app
from core.rules import assess
from study.datasets import load_datasets
from study.scan import failure_reason, rescan_redirect_failures, run_study
from study.summarise import rebuild_summaries

SECRET = "SUPER_SECRET_COOKIE_VALUE_98765"
SAVED_HEADER_FIELDS = {
    "Content-Security-Policy",
    "Content-Security-Policy-Report-Only",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
}

ALL_HEADERS = [
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'"),
    ("Strict-Transport-Security", "max-age=31536000"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "geolocation=()"),
]


def write_raw_fixture(raw_dir: Path) -> None:
    raw_dir.mkdir(parents=True, exist_ok=True)

    dirfast_rows = [
        {
            "domain": "alpha.example",
            "checked_at": "2026-12-20T09:00:00Z",
            "headers": {"grade": "A", "score": 100},
            "http": {
                "status": 200,
                "headers": {
                    "content-security-policy": (
                        "default-src 'self'; object-src 'none'"
                    ),
                    "strict-transport-security": "max-age=31536000",
                    "x-frame-options": "DENY",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "strict-origin-when-cross-origin",
                    "permissions-policy": "geolocation=()",
                },
            },
        },
        {
            "domain": "blocked.example",
            "checked_at": "2026-12-20T09:00:00Z",
            "headers": {"grade": "F", "score": 0},
            "http": {"status": 403, "headers": {}},
        },
        {
            "domain": "gamma.example",
            "checked_at": "2026-12-15T09:00:00Z",
            "headers": {"grade": "F", "score": 0},
            "http": {"status": 200, "headers": {}},
        },
        {
            "domain": "epsilon.example",
            "checked_at": "2026-12-20T09:00:00Z",
            "headers": {"grade": "D", "score": 25},
            "http": {
                "status": 404,
                "headers": {
                    "strict-transport-security": "max-age=31536000",
                },
            },
        },
    ]
    with (raw_dir / "dirfast-latest.jsonl").open("w", encoding="utf-8") as f:
        for row in dirfast_rows:
            f.write(json.dumps(row) + "\n")

    with (raw_dir / "dirfast-latest.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.writer(f)
        writer.writerow(
            ["domain", "checked_at", "http_blocked", "headers_grade"]
        )
        writer.writerow(["alpha.example", "2026-12-20T09:00:00Z", "False", "A"])
        writer.writerow(["blocked.example", "2026-12-20T09:00:00Z", "True", "F"])
        writer.writerow(["gamma.example", "2026-12-15T09:00:00Z", "False", "F"])
        writer.writerow(["epsilon.example", "2026-12-20T09:00:00Z", "False", "D"])

    columns = [
        "rank",
        "domain",
        "http_status",
        "final_url",
        "server",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "content-security-policy",
        "content-security-policy-report-only",
        "referrer-policy",
        "permissions-policy",
    ]
    with (raw_dir / "coresec-top-1000-2026.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.writer(f)
        writer.writerow(columns)
        writer.writerow(
            [
                "1",
                "alpha.example",
                "200",
                "https://alpha.example/secret/path",
                "srv",
                "max-age=31536000",
                "",
                "",
                "",
                "",
                "",
                "",
            ]
        )
        writer.writerow(
            ["2", "beta.example", "202", "https://beta.example/", "srv"]
            + [""] * 7
        )
        writer.writerow(
            ["3", "gamma.example", "403", "https://gamma.example/", "srv"]
            + [""] * 7
        )
        writer.writerow(
            ["4", "delta.example", "404", "https://delta.example/", "srv"]
            + [""] * 7
        )


def test_dataset_loader_filters_dedupes_and_rebuilds_api_counts(tmp_path):
    raw_dir = tmp_path / "raw"
    write_raw_fixture(raw_dir)
    database = Database(tmp_path / "test.db")

    counts = load_datasets(database, raw_dir)
    assert counts["dirfast_raw_rows"] == 4
    assert counts["dirfast_rows"] == 3
    assert counts["coresec_raw_rows"] == 4
    assert counts["coresec_rows"] == 2
    assert counts["overlap_domains"] == 1
    assert counts["unique_domains"] == 4

    totals = database.dataset_totals()
    assert totals == {
        "dirfast": {"rows": 3},
        "coresec": {"rows": 2},
        "unique_domains": 4,
    }

    client = TestClient(create_app(db_path=tmp_path / "test.db"))
    stats = client.get("/stats").json()
    assert stats["dataset"] == totals
    # No study sites yet, so the study stays empty.
    assert stats["study"] == {
        "total_sites": 0,
        "scanned": 0,
        "failed": 0,
        "by_group": {},
    }

    combined = client.get("/dataset?limit=50&offset=0").json()
    assert combined["total"] == 4
    by_domain = {item["domain"]: item for item in combined["items"]}
    assert set(by_domain) == {
        "alpha.example",
        "beta.example",
        "gamma.example",
        "epsilon.example",
    }
    # The newest row is alpha's DirFast row.
    assert by_domain["alpha.example"]["source"] == "dirfast"
    assert by_domain["alpha.example"]["dataset_grade"] == "A"
    assert by_domain["alpha.example"]["measured_on"] == "2026-12-20"
    assert by_domain["epsilon.example"]["source"] == "dirfast"
    assert by_domain["gamma.example"]["measured_on"] == "2026-12-15"
    # CoreSec rows have no source grade.
    assert by_domain["beta.example"]["source"] == "coresec"
    assert by_domain["beta.example"]["dataset_grade"] is None
    assert by_domain["beta.example"]["measured_on"] == "2026-12-14"

    for item in combined["items"]:
        assert set(item["headers"]) == {
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy",
        }
        pairs = [
            (name, value)
            for name, value in item["headers"].items()
            if value is not None
        ]
        expected = assess(pairs)
        assert item["score"] == expected["score"]
        assert item["class"] == expected["class"]

    # Source filters show every kept row for that source, including duplicates.
    dirfast = client.get("/dataset?source=dirfast").json()
    assert dirfast["total"] == 3
    coresec = client.get("/dataset?source=coresec").json()
    assert coresec["total"] == 2
    weak_coresec = client.get(
        "/dataset?source=coresec&class=weak&limit=1&offset=0"
    ).json()
    assert weak_coresec["total"] == 2
    assert len(weak_coresec["items"]) == 1

    # No full URLs or paths from the raw files are stored.
    conn = database.connect()
    try:
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(dataset_records)")
        }
        rows = conn.execute("SELECT * FROM dataset_records").fetchall()
    finally:
        conn.close()
    assert "final_url" not in columns
    assert "secret/path" not in json.dumps([dict(row) for row in rows])

    # A saved snapshot date is available in the meta table.
    assert database.get_meta("coresec_measured_on") == "2026-12-14"
    assert database.get_meta("dirfast_snapshot") == "2026-12-20T09:00:00Z"


def make_sites_csv(path: Path) -> None:
    rows = [
        ("https://one.example/", "university", "One University"),
        ("https://two.example/", "university", "Two University"),
        ("https://three.example/", "government", "Three Ministry"),
        ("https://four.example/", "government", "Four Ministry"),
        ("https://five.example/", "university", "Five University"),
        ("https://six.example/", "government", "Six Ministry"),
        ("https://seven.example/", "university", "Seven University"),
    ]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "group", "name", "source", "checked"])
        for url, group, name in rows:
            writer.writerow([url, group, name, "test", ""])


def success_fetch(hostname, headers):
    return {
        "hostname": hostname,
        "headers": headers,
        "cookies": [],
        "redirects": [
            {
                "hop": 1,
                "scheme": "http",
                "host": hostname,
                "port": 80,
                "status": 301,
                "location_scheme": "https",
                "location_host": hostname,
            },
            {
                "hop": 2,
                "scheme": "https",
                "host": hostname,
                "port": 443,
                "status": 200,
                "location_scheme": None,
                "location_host": None,
            },
        ],
        "tls": None,
    }


def test_failure_reason_mapping():
    cases = [
        (fetcher.FetchError("fetch_failed", "DNS lookup failed."), "dns"),
        (
            fetcher.FetchError("fetch_failed", "DNS lookup returned no address."),
            "dns",
        ),
        (fetcher.FetchError("fetch_failed", "The target did not answer."), "connection"),
        (fetcher.FetchError("fetch_failed", "The request failed."), "connection"),
        (fetcher.FetchError("timeout", "Fetch timed out."), "timeout"),
        (fetcher.FetchError("tls_error", "TLS handshake failed."), "tls"),
        (fetcher.FetchError("bad_status", "The final response status is 403."), "bad_status"),
    ]
    for error, expected in cases:
        assert failure_reason(error) == expected


def test_study_scan_retries_once_marks_study_and_rebuilds_summary(tmp_path):
    sites_path = tmp_path / "sites.csv"
    make_sites_csv(sites_path)
    database = Database(tmp_path / "study.db")

    # Existing manual and demo-style scans must not count as study scans.
    manual = {
        "created_at": "2026-12-21T10:00:00Z",
        "source": "manual",
        "hostname": "manual.example",
        "score": 60,
        "class": "needs_review",
        "findings": [],
        "cookies": [],
        "redirects": [],
        "tls": None,
    }
    database.save_assessment(manual, is_study=False)
    demo = {
        **manual,
        "source": "scan",
        "hostname": "demo.example",
        "score": 100,
        "class": "good",
        "redirects": manual["redirects"],
    }
    database.save_assessment(demo, is_study=False)

    calls = []
    attempts = {}
    headers_by_host = {
        "one.example": ALL_HEADERS,
        "two.example": [
            ("Strict-Transport-Security", "max-age=0"),
        ],
        "six.example": [("X-Frame-Options", "DENY")],
        "seven.example": [
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
        ],
    }

    def fake_fetch(url, settings):
        hostname = url.split("://", 1)[1].strip("/")
        calls.append(hostname)
        attempts[hostname] = attempts.get(hostname, 0) + 1
        if hostname == "two.example" and attempts[hostname] == 1:
            raise fetcher.FetchError("fetch_failed", "DNS lookup failed.")
        if hostname == "three.example":
            raise fetcher.FetchError("timeout", "Fetch timed out.")
        if hostname == "four.example":
            raise fetcher.FetchError(
                "tls_error", "The certificate is invalid or expired."
            )
        if hostname == "five.example":
            raise fetcher.FetchError(
                "bad_status", "The final response status is 403."
            )
        if hostname == "six.example" and attempts[hostname] == 1:
            raise fetcher.FetchError("fetch_failed", "The target did not answer.")
        return success_fetch(hostname, headers_by_host[hostname])

    pauses = []

    def fake_sleep(seconds):
        pauses.append(seconds)

    summary = run_study(
        database,
        sites_path,
        settings=fetcher.FetchSettings(),
        pause=0.01,
        sleep_fn=fake_sleep,
        fetch_fn=fake_fetch,
        progress=lambda line: None,
    )

    # First pass visits every site once, then retryable failures are retried
    # later in the run. Non-retryable failures are not retried.
    assert calls[:7] == [
        "one.example",
        "two.example",
        "three.example",
        "four.example",
        "five.example",
        "six.example",
        "seven.example",
    ]
    assert calls[7:] == ["two.example", "three.example", "six.example"]
    assert attempts == {
        "one.example": 1,
        "two.example": 2,
        "three.example": 2,
        "four.example": 1,
        "five.example": 1,
        "six.example": 2,
        "seven.example": 1,
    }
    assert len(pauses) == 9
    assert all(seconds == 0.01 for seconds in pauses)

    study = summary["study"]
    assert study["total_sites"] == 7
    assert study["scanned"] == 4
    assert study["failed"] == 3
    assert study["failure_reasons"] == {
        "dns": 0,
        "timeout": 1,
        "connection": 0,
        "tls": 1,
        "bad_status": 1,
    }
    university = study["by_group"]["university"]
    assert university["total"] == 4
    assert university["scanned"] == 3
    assert university["failed"] == 1
    assert university["average_score"] == 40.0
    assert university["by_class"] == {
        "good": 1,
        "needs_review": 0,
        "weak": 2,
    }
    assert university["failure_reasons"] == {
        "dns": 0,
        "timeout": 0,
        "connection": 0,
        "tls": 0,
        "bad_status": 1,
    }
    government = study["by_group"]["government"]
    assert government["total"] == 3
    assert government["scanned"] == 1
    assert government["failed"] == 2
    assert government["average_score"] == 15.0
    assert government["failure_reasons"] == {
        "dns": 0,
        "timeout": 1,
        "connection": 0,
        "tls": 1,
        "bad_status": 0,
    }
    assert summary["header_presence"] == {
        "Content-Security-Policy": 0.25,
        "Strict-Transport-Security": 0.5,
        "X-Frame-Options": 0.5,
        "X-Content-Type-Options": 0.5,
        "Referrer-Policy": 0.5,
        "Permissions-Policy": 0.25,
    }

    # Study scans are marked separately; failed sites have no saved report.
    conn = database.connect()
    try:
        assessment_rows = conn.execute(
            "SELECT hostname, source, is_study FROM assessments"
        ).fetchall()
        site_rows = conn.execute(
            """
            SELECT id, hostname, status, assessment_id, failure_reason,
                   scanned_at, headers_present
            FROM study_sites ORDER BY hostname
            """
        ).fetchall()
        attempt_rows = conn.execute(
            "SELECT site_id, attempt, outcome, failure_reason "
            "FROM study_attempts ORDER BY site_id, attempt"
        ).fetchall()
    finally:
        conn.close()
    study_assessments = {
        row["hostname"]
        for row in assessment_rows
        if row["is_study"] == 1
    }
    assert study_assessments == {
        "one.example",
        "two.example",
        "six.example",
        "seven.example",
    }
    assert all(
        row["source"] == "scan"
        for row in assessment_rows
        if row["is_study"] == 1
    )
    assert sum(1 for row in assessment_rows if row["is_study"] == 0) == 2
    by_host = {row["hostname"]: row for row in site_rows}
    for hostname in ("three.example", "four.example", "five.example"):
        assert by_host[hostname]["status"] == "failed"
        assert by_host[hostname]["assessment_id"] is None
        assert by_host[hostname]["headers_present"] is None
    assert by_host["three.example"]["failure_reason"] == "timeout"
    assert by_host["four.example"]["failure_reason"] == "tls"
    assert by_host["five.example"]["failure_reason"] == "bad_status"
    assert all(row["scanned_at"] for row in site_rows)
    assert len(attempt_rows) == 10
    site_ids = {row["hostname"]: row["id"] for row in site_rows}
    three_attempts = [
        row for row in attempt_rows if row["site_id"] == site_ids["three.example"]
    ]
    assert [(row["attempt"], row["outcome"]) for row in three_attempts] == [
        (1, "failed"),
        (2, "failed"),
    ]
    two_attempts = [
        row for row in attempt_rows if row["site_id"] == site_ids["two.example"]
    ]
    assert [(row["attempt"], row["outcome"], row["failure_reason"]) for row in two_attempts] == [
        (1, "failed", "dns"),
        (2, "scanned", None),
    ]

    # Saved report totals include study scans; header presence counts only them.
    client = TestClient(create_app(db_path=tmp_path / "study.db"))
    stats = client.get("/stats").json()
    assert stats["assessments"]["total"] == 6
    assert stats["assessments"]["by_source"] == {"scan": 5, "manual": 1}
    assert stats["header_presence"] == summary["header_presence"]
    assert stats["study"]["total_sites"] == 7
    assert stats["study"]["scanned"] == 4
    assert stats["study"]["failed"] == 3
    assert "One University" not in client.get("/stats").text
    assert "three.example" not in client.get("/stats").text

    # Rebuilding the summary tables from saved results reproduces the counts.
    conn = database.connect()
    try:
        def snapshot():
            return {
                "study": [
                    tuple(row)
                    for row in conn.execute(
                        "SELECT total_sites, scanned, failed "
                        "FROM summary_study"
                    )
                ],
                "groups": [
                    tuple(row)
                    for row in conn.execute(
                        "SELECT grp, total, scanned, failed, average_score, "
                        "good, needs_review, weak, dns, timeout, connection, "
                        "tls, bad_status FROM summary_study_groups "
                        "ORDER BY grp"
                    )
                ],
                "headers": [
                    tuple(row)
                    for row in conn.execute(
                        "SELECT header, present, total, fraction "
                        "FROM summary_header_presence ORDER BY header"
                    )
                ],
                "dataset": [
                    tuple(row)
                    for row in conn.execute(
                        "SELECT source, rows FROM summary_dataset ORDER BY source"
                    )
                ],
            }

        before = snapshot()
        rebuild_summaries(tmp_path / "study.db")
        after = snapshot()
    finally:
        conn.close()
    assert before == after

    # The standalone command also rebuilds the tables from saved scans.
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "study.summarise",
            "--db",
            str(tmp_path / "study.db"),
        ],
        capture_output=True,
        text=True,
        check=True,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert "Study sites: 7 total, 4 scanned, 3 failed." in result.stdout
    assert "unique_domains=0" in result.stdout


def test_study_saves_only_security_header_values_and_cookie_values_without_secret(
    tmp_path,
):
    sites_path = tmp_path / "sites.csv"
    with sites_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "group", "name", "source", "checked"])
        writer.writerow(
            ["https://one.example/", "university", "One University", "test", ""]
        )
    database = Database(tmp_path / "study.db")

    headers = ALL_HEADERS + [
        ("Content-Security-Policy-Report-Only", "default-src 'none'"),
        ("Server", "test-server"),
        ("X-Custom", "other-header"),
        ("Set-Cookie", f"session={SECRET}; Secure; HttpOnly; SameSite=Lax"),
    ]

    def fake_fetch(url, settings):
        fetched = success_fetch("one.example", headers)
        fetched["cookies"] = [
            {
                "name": "session",
                "secure": True,
                "http_only": True,
                "same_site": "Lax",
                "findings": [],
            }
        ]
        return fetched

    run_study(
        database,
        sites_path,
        settings=fetcher.FetchSettings(),
        pause=0,
        sleep_fn=lambda seconds: None,
        fetch_fn=fake_fetch,
        progress=lambda line: None,
    )

    # A non-study report never saves header values.
    manual = {
        "created_at": "2026-12-21T10:00:00Z",
        "source": "manual",
        "hostname": "manual.example",
        "score": 60,
        "class": "needs_review",
        "findings": [],
        "cookies": [],
        "redirects": [],
        "tls": None,
        "header_values": {"X-Frame-Options": ["DENY"]},
    }
    manual_id = database.save_assessment(manual, is_study=False)

    conn = database.connect()
    try:
        rows = conn.execute(
            "SELECT id, is_study, score, class, findings, header_values "
            "FROM assessments ORDER BY id"
        ).fetchall()
        all_text = json.dumps([dict(row) for row in rows])
    finally:
        conn.close()

    by_study = {row["is_study"]: row for row in rows}
    study_row = by_study[1]
    assert by_study[0]["id"] == manual_id
    assert by_study[0]["header_values"] is None
    assert study_row["header_values"] is not None
    saved = json.loads(study_row["header_values"])
    assert set(saved) == SAVED_HEADER_FIELDS
    assert saved["Content-Security-Policy-Report-Only"] == ["default-src 'none'"]
    assert saved["X-Frame-Options"] == ["DENY"]
    assert "test-server" not in all_text
    assert "other-header" not in all_text
    assert SECRET not in all_text

    # The saved values recalculate the same result.
    recalculated = assess(saved)
    assert recalculated["score"] == study_row["score"]
    assert recalculated["class"] == study_row["class"]
    saved_findings = json.loads(study_row["findings"])
    assert [item["id"] for item in recalculated["findings"]] == [
        item["id"] for item in saved_findings
    ]


def test_rescan_redirect_failures_only_touches_redirect_failures(tmp_path):
    sites_path = tmp_path / "sites.csv"
    rows = [
        ("https://redir.example/", "university", "Redirect University"),
        ("https://tls.example/", "university", "TLS University"),
        ("https://dns.example/", "government", "DNS Ministry"),
        ("https://ok.example/", "government", "OK Ministry"),
    ]
    with sites_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "group", "name", "source", "checked"])
        for url, group, name in rows:
            writer.writerow([url, group, name, "test", ""])
    database = Database(tmp_path / "study.db")

    def first_fetch(url, settings):
        hostname = url.split("://", 1)[1].strip("/")
        if hostname == "redir.example":
            raise fetcher.FetchError(
                "too_many_redirects", "More than 5 redirects."
            )
        if hostname == "tls.example":
            raise fetcher.FetchError(
                "tls_error", "The certificate is invalid or expired."
            )
        if hostname == "dns.example":
            raise fetcher.FetchError("fetch_failed", "DNS lookup failed.")
        return success_fetch(hostname, ALL_HEADERS)

    run_study(
        database,
        sites_path,
        settings=fetcher.FetchSettings(),
        pause=0,
        sleep_fn=lambda seconds: None,
        fetch_fn=first_fetch,
        progress=lambda line: None,
    )
    conn = database.connect()
    try:
        before = {
            row["hostname"]: dict(row)
            for row in conn.execute(
                "SELECT hostname, status, assessment_id, failure_reason, "
                "error_code FROM study_sites"
            )
        }
        attempts_before = {
            row["hostname"]: row["count"]
            for row in conn.execute(
                "SELECT s.hostname, COUNT(*) AS count FROM study_attempts a "
                "JOIN study_sites s ON s.id = a.site_id GROUP BY s.hostname"
            )
        }
    finally:
        conn.close()

    calls = []

    def second_fetch(url, settings):
        hostname = url.split("://", 1)[1].strip("/")
        calls.append(hostname)
        return success_fetch(hostname, ALL_HEADERS)

    summary = rescan_redirect_failures(
        database,
        sites_path,
        settings=fetcher.FetchSettings(),
        pause=0,
        sleep_fn=lambda seconds: None,
        fetch_fn=second_fetch,
        progress=lambda line: None,
    )

    assert calls == ["redir.example"]
    conn = database.connect()
    try:
        after = {
            row["hostname"]: dict(row)
            for row in conn.execute(
                "SELECT hostname, status, assessment_id, failure_reason, "
                "error_code FROM study_sites"
            )
        }
        attempts_after = {
            row["hostname"]: row["count"]
            for row in conn.execute(
                "SELECT s.hostname, COUNT(*) AS count FROM study_attempts a "
                "JOIN study_sites s ON s.id = a.site_id GROUP BY s.hostname"
            )
        }
        note = conn.execute(
            "SELECT value FROM meta WHERE key = 'study_rescan_note'"
        ).fetchone()
        redir_attempts = [
            tuple(row)
            for row in conn.execute(
                "SELECT attempt, outcome FROM study_attempts a "
                "JOIN study_sites s ON s.id = a.site_id "
                "WHERE s.hostname = 'redir.example' ORDER BY attempt"
            )
        ]
    finally:
        conn.close()

    assert after["redir.example"]["status"] == "scanned"
    assert after["redir.example"]["assessment_id"] is not None
    assert redir_attempts == [(1, "failed"), (2, "failed"), (3, "scanned")]
    for hostname in ("tls.example", "dns.example", "ok.example"):
        assert after[hostname] == before[hostname]
        assert attempts_after[hostname] == attempts_before[hostname]
    assert note is not None
    assert "redirect" in note["value"].lower()
    assert summary["study"]["scanned"] == 2
    assert summary["study"]["failed"] == 2


def test_full_rescan_archives_old_results_and_only_new_run_feeds_stats(
    tmp_path,
):
    sites_path = tmp_path / "sites.csv"
    with sites_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "group", "name", "source", "checked"])
        writer.writerow(
            ["https://one.example/", "university", "One University", "test", ""]
        )
        writer.writerow(
            ["https://two.example/", "government", "Two Ministry", "test", ""]
        )
    database = Database(tmp_path / "study.db")

    def first_fetch(url, settings):
        hostname = url.split("://", 1)[1].strip("/")
        if hostname == "two.example":
            raise fetcher.FetchError(
                "bad_status", "The final response status is 403."
            )
        return success_fetch(hostname, ALL_HEADERS)

    run_study(
        database,
        sites_path,
        settings=fetcher.FetchSettings(),
        pause=0,
        sleep_fn=lambda seconds: None,
        fetch_fn=first_fetch,
        progress=lambda line: None,
    )
    conn = database.connect()
    try:
        old_assessment_id = conn.execute(
            "SELECT assessment_id FROM study_sites "
            "WHERE hostname = 'one.example'"
        ).fetchone()["assessment_id"]
        old_attempt_ids = [
            row["id"]
            for row in conn.execute(
                "SELECT id FROM study_attempts ORDER BY id"
            )
        ]
    finally:
        conn.close()
    assert old_assessment_id is not None
    assert len(old_attempt_ids) == 2

    second_headers = [
        ("Strict-Transport-Security", "max-age=0"),
        ("X-Frame-Options", "DENY"),
    ]

    def second_fetch(url, settings):
        hostname = url.split("://", 1)[1].strip("/")
        headers = second_headers if hostname == "one.example" else ALL_HEADERS
        return success_fetch(hostname, headers)

    summary = run_study(
        database,
        sites_path,
        settings=fetcher.FetchSettings(),
        pause=0,
        sleep_fn=lambda seconds: None,
        fetch_fn=second_fetch,
        progress=lambda line: None,
    )

    assert summary["study"]["scanned"] == 2
    assert summary["study"]["failed"] == 0
    assert summary["study"]["by_group"]["university"][
        "average_score"
    ] == 15.0
    assert summary["study"]["by_group"]["government"][
        "average_score"
    ] == 100.0
    assert summary["header_presence"] == {
        "Content-Security-Policy": 0.5,
        "Strict-Transport-Security": 1.0,
        "X-Frame-Options": 1.0,
        "X-Content-Type-Options": 0.5,
        "Referrer-Policy": 0.5,
        "Permissions-Policy": 0.5,
    }

    client = TestClient(create_app(db_path=tmp_path / "study.db"))
    stats = client.get("/stats").json()
    assert stats["assessments"]["total"] == 2
    assert stats["assessments"]["by_source"] == {"scan": 2, "manual": 0}
    assert stats["assessments"]["by_class"] == {
        "good": 1,
        "needs_review": 0,
        "weak": 1,
    }
    assert stats["assessments"]["average_score"] == 57.5
    assert stats["study"]["scanned"] == 2
    assert stats["study"]["failed"] == 0

    conn = database.connect()
    try:
        runs = [
            tuple(row)
            for row in conn.execute(
                "SELECT id, status, fetcher_version FROM study_runs "
                "ORDER BY id"
            )
        ]
        archive_rows = conn.execute(
            "SELECT * FROM study_sites_archive ORDER BY hostname"
        ).fetchall()
        old_assessment = conn.execute(
            "SELECT id, study_run_id, superseded FROM assessments "
            "WHERE id = ?",
            (old_assessment_id,),
        ).fetchone()
        old_attempts = conn.execute(
            "SELECT id, study_run_id, superseded FROM study_attempts "
            "WHERE id IN (?, ?)",
            tuple(old_attempt_ids),
        ).fetchall()
        new_study = conn.execute(
            "SELECT study_run_id, superseded, header_values "
            "FROM assessments WHERE is_study = 1 AND superseded = 0"
        ).fetchall()
        new_attempts = conn.execute(
            "SELECT study_run_id, superseded FROM study_attempts "
            "WHERE superseded = 0"
        ).fetchall()
    finally:
        conn.close()

    assert runs == [
        (1, "superseded", "0.2"),
        (2, "active", "0.2"),
    ]
    assert len(archive_rows) == 2
    archive_by_host = {
        row["hostname"]: row for row in archive_rows
    }
    assert archive_by_host["one.example"]["study_run_id"] == 1
    assert archive_by_host["one.example"]["status"] == "scanned"
    assert archive_by_host["one.example"]["superseded"] == 1
    assert archive_by_host["two.example"]["status"] == "failed"
    assert archive_by_host["two.example"]["failure_reason"] == "bad_status"
    assert old_assessment["id"] == old_assessment_id
    assert old_assessment["study_run_id"] == 1
    assert old_assessment["superseded"] == 1
    assert len(old_attempts) == 2
    assert all(
        row["study_run_id"] == 1 and row["superseded"] == 1
        for row in old_attempts
    )
    assert len(new_study) == 2
    assert all(row["study_run_id"] == 2 for row in new_study)
    assert all(row["header_values"] is not None for row in new_study)
    assert len(new_attempts) == 2
    assert all(
        row["study_run_id"] == 2 and row["superseded"] == 0
        for row in new_attempts
    )
