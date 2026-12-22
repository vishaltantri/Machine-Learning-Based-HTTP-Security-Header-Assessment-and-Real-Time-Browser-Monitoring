"""SQLite storage for saved HeaderGuard assessments, datasets and study scans."""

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
    is_study INTEGER NOT NULL DEFAULT 0,
    hostname TEXT,
    score INTEGER NOT NULL,
    class TEXT NOT NULL,
    findings TEXT NOT NULL,
    cookies TEXT NOT NULL,
    redirects TEXT NOT NULL,
    tls TEXT,
    header_values TEXT
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dataset_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('dirfast', 'coresec')),
    measured_on TEXT NOT NULL,
    score INTEGER NOT NULL,
    class TEXT NOT NULL,
    dataset_grade TEXT,
    headers TEXT NOT NULL,
    is_primary INTEGER NOT NULL DEFAULT 1,
    UNIQUE (source, domain)
);

CREATE TABLE IF NOT EXISTS study_sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    grp TEXT NOT NULL CHECK (grp IN ('university', 'government')),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'scanned', 'failed')),
    assessment_id INTEGER,
    scanned_at TEXT,
    failure_reason TEXT CHECK (
        failure_reason IS NULL OR failure_reason IN
        ('dns', 'timeout', 'connection', 'tls', 'bad_status')
    ),
    error_code TEXT,
    error_message TEXT,
    headers_present TEXT
);

CREATE TABLE IF NOT EXISTS study_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('scanned', 'failed')),
    failure_reason TEXT,
    error_code TEXT,
    error_message TEXT,
    recorded_at TEXT NOT NULL,
    assessment_id INTEGER,
    UNIQUE (site_id, attempt)
);

CREATE TABLE IF NOT EXISTS summary_study (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generated_at TEXT NOT NULL,
    total_sites INTEGER NOT NULL,
    scanned INTEGER NOT NULL,
    failed INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS summary_study_groups (
    grp TEXT PRIMARY KEY,
    total INTEGER NOT NULL,
    scanned INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    average_score REAL,
    good INTEGER NOT NULL,
    needs_review INTEGER NOT NULL,
    weak INTEGER NOT NULL,
    dns INTEGER NOT NULL DEFAULT 0,
    timeout INTEGER NOT NULL DEFAULT 0,
    connection INTEGER NOT NULL DEFAULT 0,
    tls INTEGER NOT NULL DEFAULT 0,
    bad_status INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS summary_header_presence (
    header TEXT PRIMARY KEY,
    present INTEGER NOT NULL,
    total INTEGER NOT NULL,
    fraction REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS summary_dataset (
    source TEXT PRIMARY KEY,
    rows INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS summary_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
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

SAVED_HEADER_FIELDS = (
    *HEADER_PRESENCE_FIELDS,
    "Content-Security-Policy-Report-Only",
)

FAILURE_REASONS = ("dns", "timeout", "connection", "tls", "bad_status")
STUDY_GROUPS = ("university", "government")


class Database:
    """Small SQLite store. The database file is created on first use."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else DEFAULT_DB_PATH

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.executescript(SCHEMA)
        columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(assessments)")
        }
        if "is_study" not in columns:
            conn.execute(
                "ALTER TABLE assessments "
                "ADD COLUMN is_study INTEGER NOT NULL DEFAULT 0"
            )
            conn.commit()
        if "header_values" not in columns:
            conn.execute(
                "ALTER TABLE assessments ADD COLUMN header_values TEXT"
            )
            conn.commit()
        return conn

    def connect(self) -> sqlite3.Connection:
        """Return a connection with the schema ready. Caller closes it."""
        return self._connect()

    def save_assessment(self, report: dict, is_study: bool = False) -> int:
        """Save a scan or manual report and return its new id."""
        header_values = None
        if is_study and isinstance(report.get("header_values"), dict):
            filtered = {
                name: [str(value) for value in report["header_values"][name]]
                for name in SAVED_HEADER_FIELDS
                if report["header_values"].get(name)
            }
            header_values = json.dumps(filtered)
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO assessments (
                        created_at, source, is_study, hostname, score, class,
                        findings, cookies, redirects, tls, header_values
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report["created_at"],
                        report["source"],
                        1 if is_study else 0,
                        report["hostname"],
                        report["score"],
                        report["class"],
                        json.dumps(report["findings"]),
                        json.dumps(report["cookies"]),
                        json.dumps(report["redirects"]),
                        json.dumps(report["tls"])
                        if report["tls"] is not None
                        else None,
                        header_values,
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

    def set_meta(self, key: str, value: str) -> None:
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO meta (key, value) VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (key, value),
                )
        finally:
            conn.close()

    def get_meta(self, key: str) -> str | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = ?", (key,)
            ).fetchone()
        finally:
            conn.close()
        return row["value"] if row is not None else None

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
        """Return study totals from the saved summary tables."""
        empty = {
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
        conn = self._connect()
        try:
            summary = conn.execute(
                "SELECT total_sites, scanned, failed "
                "FROM summary_study WHERE id = 1"
            ).fetchone()
            if summary is None or summary["total_sites"] == 0:
                return empty
            header_presence = {
                name: 0.0 for name in HEADER_PRESENCE_FIELDS
            }
            for row in conn.execute(
                "SELECT header, fraction FROM summary_header_presence"
            ):
                if row["header"] in header_presence:
                    header_presence[row["header"]] = float(row["fraction"])
            by_group: dict[str, dict] = {}
            for row in conn.execute(
                """
                SELECT * FROM summary_study_groups
                ORDER BY CASE grp WHEN 'university' THEN 0 ELSE 1 END
                """
            ):
                by_group[row["grp"]] = {
                    "total": row["total"],
                    "scanned": row["scanned"],
                    "failed": row["failed"],
                    "average_score": row["average_score"],
                    "by_class": {
                        "good": row["good"],
                        "needs_review": row["needs_review"],
                        "weak": row["weak"],
                    },
                    "failure_reasons": {
                        reason: row[reason] for reason in FAILURE_REASONS
                    },
                }
        finally:
            conn.close()
        return {
            "header_presence": header_presence,
            "study": {
                "total_sites": summary["total_sites"],
                "scanned": summary["scanned"],
                "failed": summary["failed"],
                "by_group": by_group,
            },
        }

    def dataset_totals(self) -> dict:
        """Return dataset totals from the saved summary tables."""
        conn = self._connect()
        try:
            rows = {
                row["source"]: row["rows"]
                for row in conn.execute(
                    "SELECT source, rows FROM summary_dataset"
                )
            }
            unique = conn.execute(
                "SELECT value FROM summary_meta "
                "WHERE key = 'dataset_unique_domains'"
            ).fetchone()
        finally:
            conn.close()
        return {
            "dirfast": {"rows": rows.get("dirfast", 0)},
            "coresec": {"rows": rows.get("coresec", 0)},
            "unique_domains": int(unique["value"]) if unique is not None else 0,
        }

    def dataset_rows(
        self,
        source: str | None,
        score_class: str | None,
        limit: int,
        offset: int,
    ) -> tuple[int, list[dict]]:
        """Return one page of dataset rows.

        With no source filter, duplicate domains are counted once by using
        the primary row for each domain. A source filter returns every kept
        row for that source.
        """
        where = []
        params: list[object] = []
        if source is None:
            where.append("is_primary = 1")
        else:
            where.append("source = ?")
            params.append(source)
        if score_class is not None:
            where.append("class = ?")
            params.append(score_class)
        where_sql = " WHERE " + " AND ".join(where)

        conn = self._connect()
        try:
            total = conn.execute(
                f"SELECT COUNT(*) AS count FROM dataset_records{where_sql}",
                params,
            ).fetchone()["count"]
            rows = conn.execute(
                f"""
                SELECT domain, source, measured_on, score, class,
                       dataset_grade, headers
                FROM dataset_records{where_sql}
                ORDER BY domain COLLATE NOCASE, source
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        finally:
            conn.close()
        items = [
            {
                "domain": row["domain"],
                "source": row["source"],
                "measured_on": row["measured_on"],
                "score": row["score"],
                "class": row["class"],
                "dataset_grade": row["dataset_grade"],
                "headers": json.loads(row["headers"]),
            }
            for row in rows
        ]
        return int(total), items
