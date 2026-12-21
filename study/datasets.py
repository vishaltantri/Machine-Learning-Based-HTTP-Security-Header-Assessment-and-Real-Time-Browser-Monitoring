"""Load the filtered DirFast and CoreSec datasets into SQLite.

Raw downloads live in data/raw/ and are never edited after download.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from backend.db import (
    DEFAULT_DB_PATH,
    HEADER_PRESENCE_FIELDS,
    Database,
)
from core.rules import assess
from study.summarise import rebuild_summaries

DIRFAST_PAGE_URL = "https://pseo.rovy.tech/dataset/"
DIRFAST_JSONL_URL = "https://pseo.rovy.tech/dataset/latest.jsonl"
DIRFAST_CSV_URL = "https://pseo.rovy.tech/dataset/latest.csv"
CORESEC_PAGE_URL = "https://coresec.io/data/security-headers-top-1000-2026"
CORESEC_CSV_URL = (
    "https://coresec.io/data/security-headers-top-1000-2026.csv"
)
CORESEC_MEASURED_ON = "2026-12-14"
DEFAULT_RAW_DIR = Path("data") / "raw"
DB_PATH_ENV = "HEADERGUARD_DB"

DIRFAST_JSONL_NAME = "dirfast-latest.jsonl"
DIRFAST_CSV_NAME = "dirfast-latest.csv"
CORESEC_CSV_NAME = "coresec-top-1000-2026.csv"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalise_domain(domain: str) -> str:
    return str(domain or "").strip().lower().rstrip(".")


def _download_if_missing(url: str, path: Path) -> None:
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(
        url, headers={"User-Agent": "HeaderGuard/0.1"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read()
    path.write_bytes(data)


def ensure_raw_files(raw_dir: str | os.PathLike = DEFAULT_RAW_DIR) -> dict:
    raw = Path(raw_dir)
    paths = {
        "dirfast_jsonl": raw / DIRFAST_JSONL_NAME,
        "dirfast_csv": raw / DIRFAST_CSV_NAME,
        "coresec_csv": raw / CORESEC_CSV_NAME,
    }
    _download_if_missing(DIRFAST_JSONL_URL, paths["dirfast_jsonl"])
    _download_if_missing(DIRFAST_CSV_URL, paths["dirfast_csv"])
    _download_if_missing(CORESEC_CSV_URL, paths["coresec_csv"])
    return paths


def _header_map(mapping: dict) -> dict:
    lower = {str(key).lower(): value for key, value in (mapping or {}).items()}
    headers = {}
    for name in HEADER_PRESENCE_FIELDS:
        value = lower.get(name.lower())
        if isinstance(value, (list, tuple)):
            value = value[0] if value else None
        if value is None:
            headers[name] = None
        else:
            text = str(value)
            headers[name] = text if text.strip() else None
    return headers


def _score(headers: dict) -> dict:
    pairs = [
        (name, value)
        for name, value in headers.items()
        if value is not None
    ]
    result = assess(pairs)
    return {"score": result["score"], "class": result["class"]}


def parse_dirfast(jsonl_path: Path, csv_path: Path) -> dict:
    """Keep DirFast rows where http_blocked is false."""
    with csv_path.open(newline="", encoding="utf-8-sig") as handle:
        csv_rows = list(csv.DictReader(handle))
    json_rows = {}
    snapshot = None
    with jsonl_path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            domain = normalise_domain(row.get("domain"))
            json_rows[domain] = row
            checked = row.get("checked_at")
            if checked and (snapshot is None or checked > snapshot):
                snapshot = checked

    kept = []
    seen = set()
    for csv_row in csv_rows:
        if str(csv_row.get("http_blocked", "")).strip().lower() == "true":
            continue
        domain = normalise_domain(csv_row.get("domain"))
        if not domain or domain in seen:
            continue
        seen.add(domain)
        row = json_rows.get(domain)
        if row is None:
            raise ValueError(f"DirFast JSONL has no row for {domain}.")
        http = row.get("http") or {}
        headers = _header_map(http.get("headers") or {})
        scored = _score(headers)
        measured_on = (
            str(row.get("checked_at") or csv_row.get("checked_at") or "")[:10]
        )
        grade = (row.get("headers") or {}).get("grade")
        if grade is None:
            grade = csv_row.get("headers_grade") or None
        kept.append(
            {
                "domain": domain,
                "source": "dirfast",
                "measured_on": measured_on,
                "score": scored["score"],
                "class": scored["class"],
                "dataset_grade": grade,
                "headers": headers,
            }
        )
    return {
        "raw_rows": len(csv_rows),
        "kept": kept,
        "snapshot": snapshot,
    }


def parse_coresec(csv_path: Path) -> dict:
    """Keep CoreSec rows with a 2xx HTTP status."""
    with csv_path.open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    kept = []
    seen = set()
    for row in rows:
        status = str(row.get("http_status", "")).strip()
        if not status.isdigit() or not 200 <= int(status) < 300:
            continue
        domain = normalise_domain(row.get("domain"))
        if not domain or domain in seen:
            continue
        seen.add(domain)
        lower_row = {
            key.lower(): value for key, value in row.items() if key is not None
        }
        headers = _header_map(lower_row)
        scored = _score(headers)
        kept.append(
            {
                "domain": domain,
                "source": "coresec",
                "measured_on": CORESEC_MEASURED_ON,
                "score": scored["score"],
                "class": scored["class"],
                "dataset_grade": None,
                "headers": headers,
            }
        )
    return {"raw_rows": len(rows), "kept": kept}


def select_primary(rows: list[dict]) -> list[dict]:
    """Mark one row per domain, using the newest measured_on date.

    On a date tie, CoreSec wins. This removes duplicate domains from the
    combined view while keeping every kept source row in storage.
    """
    grouped: dict[str, list[dict]] = {}
    for row in rows:
        grouped.setdefault(row["domain"], []).append(row)
    selected = []
    for domain in sorted(grouped):
        candidates = grouped[domain]
        winner = max(
            candidates,
            key=lambda row: (
                row["measured_on"],
                1 if row["source"] == "coresec" else 0,
            ),
        )
        for row in candidates:
            selected.append({**row, "is_primary": 1 if row is winner else 0})
    return selected


def load_datasets(
    database: Database,
    raw_dir: str | os.PathLike = DEFAULT_RAW_DIR,
) -> dict:
    """Load filtered datasets into the database and rebuild summaries."""
    paths = ensure_raw_files(raw_dir)
    dirfast = parse_dirfast(paths["dirfast_jsonl"], paths["dirfast_csv"])
    coresec = parse_coresec(paths["coresec_csv"])
    all_rows = select_primary([*dirfast["kept"], *coresec["kept"]])

    dirfast_domains = {row["domain"] for row in dirfast["kept"]}
    coresec_domains = {row["domain"] for row in coresec["kept"]}
    overlap = dirfast_domains & coresec_domains
    unique_domains = len(dirfast_domains | coresec_domains)

    conn = database.connect()
    try:
        with conn:
            conn.execute("DELETE FROM dataset_records")
            conn.executemany(
                """
                INSERT INTO dataset_records (
                    domain, source, measured_on, score, class,
                    dataset_grade, headers, is_primary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        row["domain"],
                        row["source"],
                        row["measured_on"],
                        row["score"],
                        row["class"],
                        row["dataset_grade"],
                        json.dumps(row["headers"]),
                        row["is_primary"],
                    )
                    for row in all_rows
                ],
            )
            meta = {
                "dirfast_snapshot": dirfast["snapshot"] or "",
                "coresec_measured_on": CORESEC_MEASURED_ON,
                "dataset_source_dirfast": DIRFAST_PAGE_URL,
                "dataset_source_coresec": CORESEC_PAGE_URL,
                "dataset_snapshot_saved_at": utc_now(),
                "dataset_raw_dir": str(Path(raw_dir)),
            }
            for key, value in meta.items():
                conn.execute(
                    """
                    INSERT INTO meta (key, value) VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (key, str(value)),
                )
    finally:
        conn.close()

    rebuild_summaries(database.path)
    return {
        "dirfast_raw_rows": dirfast["raw_rows"],
        "dirfast_rows": len(dirfast["kept"]),
        "coresec_raw_rows": coresec["raw_rows"],
        "coresec_rows": len(coresec["kept"]),
        "overlap_domains": len(overlap),
        "unique_domains": unique_domains,
        "dirfast_snapshot": dirfast["snapshot"],
        "coresec_measured_on": CORESEC_MEASURED_ON,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Load the filtered DirFast and CoreSec datasets."
    )
    parser.add_argument(
        "--db",
        default=os.environ.get(DB_PATH_ENV) or str(DEFAULT_DB_PATH),
        help="SQLite database path.",
    )
    parser.add_argument(
        "--raw-dir",
        default=str(DEFAULT_RAW_DIR),
        help="Folder for the raw downloads (never edited after download).",
    )
    args = parser.parse_args(argv)
    database = Database(args.db)
    counts = load_datasets(database, args.raw_dir)
    print(f"Raw files: {args.raw_dir} (not edited).")
    print(
        f"DirFast: {counts['dirfast_rows']} kept from "
        f"{counts['dirfast_raw_rows']} rows "
        f"(snapshot {counts['dirfast_snapshot']})."
    )
    print(
        f"CoreSec: {counts['coresec_rows']} kept from "
        f"{counts['coresec_raw_rows']} rows "
        f"(measured {counts['coresec_measured_on']})."
    )
    print(
        f"Overlap: {counts['overlap_domains']} domains. "
        f"Unique domains after counting duplicates once: "
        f"{counts['unique_domains']}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
