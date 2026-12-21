"""SQLite storage for saved HeaderGuard assessments."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = Path("data") / "headerguard.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('manual', 'scan')),
    hostname TEXT,
    score INTEGER NOT NULL,
    class TEXT NOT NULL,
    findings TEXT NOT NULL,
    cookies TEXT NOT NULL,
    redirects TEXT NOT NULL,
    tls TEXT
);
"""

HEADER_PRESENCE_FIELDS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)


class Database:
    """Small SQLite store. The database file is created on first use."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else DEFAULT_DB_PATH

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.executescript(SCHEMA)
        return conn

    def save_assessment(self, report: dict) -> int:
        """Save a scan or manual report and return its new id."""
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO assessments (
                        created_at, source, hostname, score, class,
                        findings, cookies, redirects, tls
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report["created_at"],
                        report["source"],
                        report["hostname"],
                        report["score"],
                        report["class"],
                        json.dumps(report["findings"]),
                        json.dumps(report["cookies"]),
                        json.dumps(report["redirects"]),
                        json.dumps(report["tls"])
                        if report["tls"] is not None
                        else None,
                    ),
                )
                return int(cursor.lastrowid)
        finally:
            conn.close()

    def get_assessment(self, assessment_id: int) -> dict | None:
        """Return one saved report, or None when it does not exist."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT id, created_at, source, hostname, score, class,
                       findings, cookies, redirects, tls
                FROM assessments WHERE id = ?
                """,
                (assessment_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "source": row["source"],
            "hostname": row["hostname"],
            "score": row["score"],
            "class": row["class"],
            "findings": json.loads(row["findings"]),
            "cookies": json.loads(row["cookies"]),
            "redirects": json.loads(row["redirects"]),
            "tls": json.loads(row["tls"]) if row["tls"] is not None else None,
        }

    def assessment_stats(self) -> dict:
        """Count saved reports and average their scores."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT source, class, score FROM assessments"
            ).fetchall()
        finally:
            conn.close()
        by_source = {"scan": 0, "manual": 0}
        by_class = {"good": 0, "needs_review": 0, "weak": 0}
        for row in rows:
            if row["source"] in by_source:
                by_source[row["source"]] += 1
            if row["class"] in by_class:
                by_class[row["class"]] += 1
        total = len(rows)
        average = (
            round(sum(row["score"] for row in rows) / total, 1)
            if total
            else None
        )
        return {
            "total": total,
            "by_source": by_source,
            "by_class": by_class,
            "average_score": average,
        }

    def study_stats(self) -> dict:
        """Return study totals. No study scans exist until Phase 6."""
        return {
            "header_presence": {
                name: 0.0 for name in HEADER_PRESENCE_FIELDS
            },
            "study": {
                "total_sites": 0,
                "scanned": 0,
                "failed": 0,
                "by_group": {},
            },
        }

    def dataset_totals(self) -> dict:
        """Return dataset totals. No dataset rows exist until Phase 6."""
        return {
            "dirfast": {"rows": 0},
            "coresec": {"rows": 0},
            "unique_domains": 0,
        }

    def dataset_rows(
        self,
        source: str | None,
        score_class: str | None,
        limit: int,
        offset: int,
    ) -> tuple[int, list[dict]]:
        """Return one page of dataset rows. Empty until Phase 6."""
        return 0, []
