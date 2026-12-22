"""Scan the study sites once, slowly, and record failures.

Study scans use the safe fetcher with certificate checks on and its own
user agent. Each study scan is marked separately from demo and manual scans.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from backend import fetcher
from backend.db import (
    DEFAULT_DB_PATH,
    HEADER_PRESENCE_FIELDS,
    SAVED_HEADER_FIELDS,
    Database,
)
from core.fixes import add_fixes
from core.parser import parse_headers
from core.rules import assess
from study.summarise import rebuild_summaries

SITES_PATH = Path("study") / "sites.csv"
DB_PATH_ENV = "HEADERGUARD_DB"
FAILURE_REASONS = ("dns", "timeout", "connection", "tls", "bad_status")
RETRYABLE_REASONS = {"dns", "timeout", "connection"}
STUDY_GROUPS = {"university", "government"}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalise_host(url: str) -> str:
    text = str(url or "").strip()
    if "://" not in text:
        text = "http://" + text
    parts = urlsplit(text)
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"Site URL has no hostname: {url!r}")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Site URL has an invalid hostname: {url!r}") from exc


def read_sites(path: str | os.PathLike = SITES_PATH) -> list[dict]:
    """Read study sites. Only the hostname is kept for storage."""
    sites = []
    seen_hosts = set()
    with Path(path).open(newline="", encoding="utf-8") as handle:
        for index, row in enumerate(csv.DictReader(handle), start=1):
            group = (row.get("group") or "").strip()
            name = (row.get("name") or "").strip()
            if group not in STUDY_GROUPS:
                raise ValueError(f"Row {index} has an invalid group.")
            if not name:
                raise ValueError(f"Row {index} has no name.")
            hostname = normalise_host(row.get("url") or "")
            if hostname in seen_hosts:
                raise ValueError(f"Duplicate site hostname: {hostname}")
            seen_hosts.add(hostname)
            sites.append(
                {
                    "url": (row.get("url") or "").strip(),
                    "hostname": hostname,
                    "name": name,
                    "group": group,
                }
            )
    return sites


def failure_reason(error: fetcher.FetchError) -> str:
    """Map fetcher errors to the five study failure reasons."""
    if error.code == "timeout":
        return "timeout"
    if error.code == "tls_error":
        return "tls"
    if error.code == "bad_status":
        return "bad_status"
    if error.code == "fetch_failed":
        message = error.message.lower()
        if "dns lookup" in message:
            return "dns"
        return "connection"
    # Redirect loops and refused addresses are connection-level failures
    # for the study. The original error code is stored separately.
    return "connection"


def headers_present(headers: list[tuple[str, str]]) -> dict:
    parsed = parse_headers(headers)
    return {
        name: any(value.strip() for value in parsed.get(name, []))
        for name in HEADER_PRESENCE_FIELDS
    }


def saveable_header_values(headers: list[tuple[str, str]]) -> dict:
    """Keep only the security header values needed to recalculate a score."""
    parsed = parse_headers(headers)
    return {
        name: parsed[name]
        for name in SAVED_HEADER_FIELDS
        if parsed.get(name)
    }


def build_report(fetched: dict) -> dict:
    result = add_fixes(assess(fetched["headers"]))
    return {
        "id": None,
        "created_at": utc_now(),
        "source": "scan",
        "hostname": fetched["hostname"],
        "score": result["score"],
        "class": result["class"],
        "findings": result["findings"],
        "cookies": fetched["cookies"],
        "redirects": fetched["redirects"],
        "tls": fetched["tls"],
        "header_values": saveable_header_values(fetched["headers"]),
    }


def _next_attempt(conn, site_id: int) -> int:
    row = conn.execute(
        "SELECT COALESCE(MAX(attempt), 0) + 1 AS next FROM study_attempts "
        "WHERE site_id = ?",
        (site_id,),
    ).fetchone()
    return int(row["next"])


def _record_success(
    database: Database,
    site_id: int,
    attempt: int,
    report: dict,
    present: dict,
    run_id: int,
) -> None:
    assessment_id = database.save_assessment(
        report, is_study=True, study_run_id=run_id
    )
    conn = database.connect()
    try:
        with conn:
            conn.execute(
                """
                UPDATE study_sites
                SET status = 'scanned', assessment_id = ?, scanned_at = ?,
                    failure_reason = NULL, error_code = NULL,
                    error_message = NULL, headers_present = ?
                WHERE id = ?
                """,
                (
                    assessment_id,
                    report["created_at"],
                    json.dumps(present),
                    site_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO study_attempts (
                    site_id, attempt, outcome, failure_reason,
                    error_code, error_message, recorded_at, assessment_id,
                    study_run_id, superseded
                ) VALUES (?, ?, 'scanned', NULL, NULL, NULL, ?, ?, ?, 0)
                """,
                (
                    site_id,
                    attempt,
                    report["created_at"],
                    assessment_id,
                    run_id,
                ),
            )
    finally:
        conn.close()


def _record_failure(
    database: Database,
    site_id: int,
    attempt: int,
    error: fetcher.FetchError,
    reason: str,
    run_id: int,
) -> None:
    recorded_at = utc_now()
    conn = database.connect()
    try:
        with conn:
            conn.execute(
                """
                UPDATE study_sites
                SET status = 'failed', assessment_id = NULL, scanned_at = ?,
                    failure_reason = ?, error_code = ?,
                    error_message = ?, headers_present = NULL
                WHERE id = ?
                """,
                (
                    recorded_at,
                    reason,
                    error.code,
                    error.message,
                    site_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO study_attempts (
                    site_id, attempt, outcome, failure_reason,
                    error_code, error_message, recorded_at, assessment_id,
                    study_run_id, superseded
                ) VALUES (?, ?, 'failed', ?, ?, ?, ?, NULL, ?, 0)
                """,
                (
                    site_id,
                    attempt,
                    reason,
                    error.code,
                    error.message,
                    recorded_at,
                    run_id,
                ),
            )
    finally:
        conn.close()


def _scan_one(
    database: Database,
    site: dict,
    attempt: int,
    settings: fetcher.FetchSettings,
    fetch_fn,
    run_id: int,
) -> tuple[str, str | None]:
    try:
        fetched = fetch_fn(site["url"], settings)
    except fetcher.FetchError as error:
        reason = failure_reason(error)
        _record_failure(
            database, site["id"], attempt, error, reason, run_id
        )
        return "failed", reason
    present = headers_present(fetched["headers"])
    report = build_report(fetched)
    _record_success(
        database, site["id"], attempt, report, present, run_id
    )
    return "scanned", None


def _initialise_sites(database: Database, sites: list[dict]) -> list[dict]:
    conn = database.connect()
    try:
        with conn:
            for site in sites:
                row = conn.execute(
                    "SELECT id FROM study_sites WHERE hostname = ?",
                    (site["hostname"],),
                ).fetchone()
                if row is None:
                    cursor = conn.execute(
                        """
                        INSERT INTO study_sites (hostname, name, grp, status)
                        VALUES (?, ?, ?, 'pending')
                        """,
                        (site["hostname"], site["name"], site["group"]),
                    )
                    site["id"] = int(cursor.lastrowid)
                else:
                    site["id"] = int(row["id"])
        rows = conn.execute(
            """
            SELECT s.id, s.hostname, s.name, s.grp, s.status,
                   s.failure_reason,
                   (SELECT COUNT(*) FROM study_attempts a
                    WHERE a.site_id = s.id) AS attempts
            FROM study_sites s
            """
        ).fetchall()
    finally:
        conn.close()
    site_by_host = {site["hostname"]: site for site in sites}
    initialised = []
    for row in rows:
        site = site_by_host.get(row["hostname"])
        if site is None:
            continue
        initialised.append(
            {
                **site,
                "id": row["id"],
                "group": row["grp"],
                "status": row["status"],
                "failure_reason": row["failure_reason"],
                "attempts": row["attempts"],
            }
        )
    initialised.sort(key=lambda site: site["id"])
    return initialised


def run_study(
    database: Database,
    sites_path: str | os.PathLike = SITES_PATH,
    settings: fetcher.FetchSettings | None = None,
    pause: float = 3.0,
    sleep_fn=time.sleep,
    fetch_fn=fetcher.fetch,
    progress=None,
) -> dict:
    """Run one clean full scan after archiving earlier study results."""
    sites = read_sites(sites_path)
    if settings is None:
        settings = fetcher.FetchSettings()

    started_at = utc_now()
    archived_run_id = database.archive_study_results(started_at)
    initialised = _initialise_sites(database, sites)
    run_id = database.create_study_run(
        started_at, fetcher.FETCHER_VERSION
    )
    database.set_meta("study_scan_started_at", started_at)
    database.set_meta("study_active_run_id", str(run_id))
    database.set_meta("study_fetcher_version", fetcher.FETCHER_VERSION)
    if archived_run_id is not None:
        database.set_meta(
            "study_archived_run_id", str(archived_run_id)
        )

    pending = [site for site in initialised if site["status"] == "pending"]
    retry_queue = [
        site
        for site in initialised
        if site["status"] == "failed"
        and site["failure_reason"] in RETRYABLE_REASONS
        and site["attempts"] == 1
    ]

    did_scan = False
    for site in pending:
        if did_scan and pause > 0:
            sleep_fn(pause)
        conn = database.connect()
        try:
            attempt = _next_attempt(conn, site["id"])
        finally:
            conn.close()
        outcome, reason = _scan_one(
            database, site, attempt, settings, fetch_fn, run_id
        )
        did_scan = True
        if progress is not None:
            suffix = f" ({reason})" if reason else ""
            progress(
                f"{site['name']} [{site['hostname']}]: {outcome}{suffix}"
            )
        if outcome == "failed" and reason in RETRYABLE_REASONS:
            retry_queue.append(site)

    for site in retry_queue:
        if pause > 0:
            sleep_fn(pause)
        conn = database.connect()
        try:
            attempt = _next_attempt(conn, site["id"])
        finally:
            conn.close()
        outcome, reason = _scan_one(
            database, site, attempt, settings, fetch_fn, run_id
        )
        did_scan = True
        if progress is not None:
            suffix = f" ({reason})" if reason else ""
            progress(
                f"retry {site['name']} [{site['hostname']}]: "
                f"{outcome}{suffix}"
            )

    finished_at = utc_now()
    database.finish_study_run(run_id, finished_at)
    database.set_meta("study_scan_finished_at", finished_at)
    summary = rebuild_summaries(database.path)
    return summary


RESCAN_NOTE = (
    "Rescanned only failed sites with redirect failures "
    "(connection / too_many_redirects) after the fetcher fix that follows "
    "redirect paths and queries. Other sites were not rescanned."
)


def rescan_redirect_failures(
    database: Database,
    sites_path: str | os.PathLike = SITES_PATH,
    settings: fetcher.FetchSettings | None = None,
    pause: float = 3.0,
    sleep_fn=time.sleep,
    fetch_fn=fetcher.fetch,
    progress=None,
) -> dict:
    """Rescan only failed study sites with redirect failures."""
    sites = read_sites(sites_path)
    _initialise_sites(database, sites)
    site_by_host = {site["hostname"]: site for site in sites}
    conn = database.connect()
    try:
        rows = conn.execute(
            """
            SELECT id, hostname, grp FROM study_sites
            WHERE status = 'failed'
              AND failure_reason = 'connection'
              AND error_code = 'too_many_redirects'
            ORDER BY id
            """
        ).fetchall()
    finally:
        conn.close()
    targets = []
    for row in rows:
        site = site_by_host.get(row["hostname"])
        if site is None:
            continue
        targets.append(
            {
                **site,
                "id": row["id"],
                "group": row["grp"],
                "status": "failed",
                "failure_reason": "connection",
            }
        )
    if settings is None:
        settings = fetcher.FetchSettings()

    active_run = database.active_study_run()
    if active_run is None:
        run_id = database.create_study_run(
            utc_now(), fetcher.FETCHER_VERSION
        )
    else:
        run_id = int(active_run["id"])

    database.set_meta("study_rescan_started_at", utc_now())
    did_scan = False
    for site in targets:
        if did_scan and pause > 0:
            sleep_fn(pause)
        conn = database.connect()
        try:
            attempt = _next_attempt(conn, site["id"])
        finally:
            conn.close()
        outcome, reason = _scan_one(
            database, site, attempt, settings, fetch_fn, run_id
        )
        did_scan = True
        if progress is not None:
            suffix = f" ({reason})" if reason else ""
            progress(
                f"rescan redirect {site['name']} [{site['hostname']}]: "
                f"{outcome}{suffix}"
            )
    database.set_meta("study_rescan_note", RESCAN_NOTE)
    database.set_meta("study_rescan_finished_at", utc_now())
    return rebuild_summaries(database.path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan study sites once, slowly, and retry DNS, timeout "
        "and connection failures once later in the run."
    )
    parser.add_argument(
        "--db",
        default=os.environ.get(DB_PATH_ENV) or str(DEFAULT_DB_PATH),
        help="SQLite database path.",
    )
    parser.add_argument(
        "--sites",
        default=str(SITES_PATH),
        help="Study site CSV path.",
    )
    parser.add_argument(
        "--pause",
        type=float,
        default=3.0,
        help="Seconds to pause between requests.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=fetcher.DEFAULT_TIMEOUT,
        help="Request timeout in seconds.",
    )
    parser.add_argument(
        "--rescan-redirects",
        action="store_true",
        help="Rescan only failed sites with redirect failures.",
    )
    args = parser.parse_args(argv)
    database = Database(args.db)
    settings = fetcher.FetchSettings(timeout=args.timeout)
    if args.rescan_redirects:
        print(
            f"Rescanning only failed redirect sites with {args.pause:g}s pause, "
            f"{args.timeout:g}s timeout, certificate checks on."
        )
        summary = rescan_redirect_failures(
            database,
            args.sites,
            settings=settings,
            pause=args.pause,
            progress=print,
        )
    else:
        print(
            f"Starting clean full study scan (fetcher "
            f"{fetcher.FETCHER_VERSION}) with {args.pause:g}s pause, "
            f"{args.timeout:g}s timeout, certificate checks on."
        )
        summary = run_study(
            database,
            args.sites,
            settings=settings,
            pause=args.pause,
            progress=print,
        )
    study = summary["study"]
    print(
        f"Study done: {study['total_sites']} total, "
        f"{study['scanned']} scanned, {study['failed']} failed. "
        f"Reasons: {study['failure_reasons']}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
