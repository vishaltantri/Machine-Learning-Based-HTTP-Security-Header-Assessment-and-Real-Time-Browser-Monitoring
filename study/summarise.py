"""Rebuild the study and dataset summary tables from saved results."""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone

from backend.db import (
    DEFAULT_DB_PATH,
    FAILURE_REASONS,
    HEADER_PRESENCE_FIELDS,
    STUDY_GROUPS,
    Database,
)

DB_PATH_ENV = "HEADERGUARD_DB"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rebuild_summaries(db_path: str | os.PathLike | None = None) -> dict:
    """Recompute all summary tables from the raw saved rows."""
    database = Database(db_path)
    conn = database.connect()
    generated_at = utc_now()
    try:
        sites = conn.execute(
            """
            SELECT s.id, s.grp, s.status, s.failure_reason,
                   s.headers_present, a.score, a.class
            FROM study_sites s
            LEFT JOIN assessments a
              ON a.id = s.assessment_id AND a.is_study = 1
             AND a.superseded = 0
            ORDER BY s.id
            """
        ).fetchall()

        total_sites = len(sites)
        scanned_sites = 0
        failed_sites = 0
        groups: dict[str, dict] = {}
        for group in STUDY_GROUPS:
            if any(site["grp"] == group for site in sites):
                groups[group] = {
                    "total": 0,
                    "scanned": 0,
                    "failed": 0,
                    "scores": [],
                    "good": 0,
                    "needs_review": 0,
                    "weak": 0,
                    **{reason: 0 for reason in FAILURE_REASONS},
                }
        header_counts = {name: 0 for name in HEADER_PRESENCE_FIELDS}

        for site in sites:
            group = groups.get(site["grp"])
            if group is None:
                continue
            group["total"] += 1
            if site["status"] == "scanned" and site["score"] is not None:
                scanned_sites += 1
                group["scanned"] += 1
                group["scores"].append(site["score"])
                if site["class"] in ("good", "needs_review", "weak"):
                    group[site["class"]] += 1
                try:
                    present = json.loads(site["headers_present"] or "{}")
                except (TypeError, json.JSONDecodeError):
                    present = {}
                for header in HEADER_PRESENCE_FIELDS:
                    if present.get(header) is True:
                        header_counts[header] += 1
            elif site["status"] == "failed":
                failed_sites += 1
                group["failed"] += 1
                if site["failure_reason"] in FAILURE_REASONS:
                    group[site["failure_reason"]] += 1

        dataset_counts = {
            "dirfast": 0,
            "coresec": 0,
        }
        for row in conn.execute(
            "SELECT source, COUNT(*) AS count FROM dataset_records GROUP BY source"
        ):
            if row["source"] in dataset_counts:
                dataset_counts[row["source"]] = row["count"]
        unique_domains = conn.execute(
            "SELECT COUNT(*) AS count FROM dataset_records WHERE is_primary = 1"
        ).fetchone()["count"]

        study_meta = {
            row["key"]: row["value"]
            for row in conn.execute("SELECT key, value FROM meta")
        }

        header_presence = {}
        for header in HEADER_PRESENCE_FIELDS:
            present = header_counts[header]
            fraction = (
                round(present / scanned_sites, 4) if scanned_sites else 0.0
            )
            header_presence[header] = fraction

        with conn:
            conn.execute("DELETE FROM summary_study")
            conn.execute("DELETE FROM summary_study_groups")
            conn.execute("DELETE FROM summary_header_presence")
            conn.execute("DELETE FROM summary_dataset")
            conn.execute("DELETE FROM summary_meta")
            conn.execute(
                """
                INSERT INTO summary_study (id, generated_at, total_sites,
                                           scanned, failed)
                VALUES (1, ?, ?, ?, ?)
                """,
                (generated_at, total_sites, scanned_sites, failed_sites),
            )
            for group_name, group in groups.items():
                average = (
                    round(sum(group["scores"]) / len(group["scores"]), 1)
                    if group["scores"]
                    else None
                )
                conn.execute(
                    """
                    INSERT INTO summary_study_groups (
                        grp, total, scanned, failed, average_score,
                        good, needs_review, weak,
                        dns, timeout, connection, tls, bad_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        group_name,
                        group["total"],
                        group["scanned"],
                        group["failed"],
                        average,
                        group["good"],
                        group["needs_review"],
                        group["weak"],
                        group["dns"],
                        group["timeout"],
                        group["connection"],
                        group["tls"],
                        group["bad_status"],
                    ),
                )
            for header, fraction in header_presence.items():
                conn.execute(
                    """
                    INSERT INTO summary_header_presence
                        (header, present, total, fraction)
                    VALUES (?, ?, ?, ?)
                    """,
                    (header, header_counts[header], scanned_sites, fraction),
                )
            for source, rows in dataset_counts.items():
                conn.execute(
                    "INSERT INTO summary_dataset (source, rows) VALUES (?, ?)",
                    (source, rows),
                )
            meta_values = dict(study_meta)
            meta_values["generated_at"] = generated_at
            meta_values["dataset_unique_domains"] = str(unique_domains)
            for key, value in meta_values.items():
                conn.execute(
                    "INSERT INTO summary_meta (key, value) VALUES (?, ?)",
                    (key, str(value)),
                )
    finally:
        conn.close()

    group_summary = {}
    for group_name, group in groups.items():
        average = (
            round(sum(group["scores"]) / len(group["scores"]), 1)
            if group["scores"]
            else None
        )
        group_summary[group_name] = {
            "total": group["total"],
            "scanned": group["scanned"],
            "failed": group["failed"],
            "average_score": average,
            "by_class": {
                "good": group["good"],
                "needs_review": group["needs_review"],
                "weak": group["weak"],
            },
            "failure_reasons": {
                reason: group[reason] for reason in FAILURE_REASONS
            },
        }

    return {
        "generated_at": generated_at,
        "study": {
            "total_sites": total_sites,
            "scanned": scanned_sites,
            "failed": failed_sites,
            "failure_reasons": {
                reason: sum(group[reason] for group in groups.values())
                for reason in FAILURE_REASONS
            },
            "by_group": group_summary,
        },
        "header_presence": header_presence,
        "dataset": {
            "dirfast": {"rows": dataset_counts["dirfast"]},
            "coresec": {"rows": dataset_counts["coresec"]},
            "unique_domains": unique_domains,
        },
        "snapshot": {
            key: value
            for key, value in sorted(
                {
                    **study_meta,
                    **{
                        "dataset_unique_domains": str(unique_domains),
                        "generated_at": generated_at,
                    },
                }.items()
            )
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rebuild HeaderGuard summary tables from saved results."
    )
    parser.add_argument(
        "--db",
        default=os.environ.get(DB_PATH_ENV) or str(DEFAULT_DB_PATH),
        help="SQLite database path.",
    )
    args = parser.parse_args(argv)
    summary = rebuild_summaries(args.db)
    study = summary["study"]
    dataset = summary["dataset"]
    print(f"Summary rebuilt at {summary['generated_at']}.")
    print(
        f"Study sites: {study['total_sites']} total, "
        f"{study['scanned']} scanned, {study['failed']} failed."
    )
    for group_name, group in study["by_group"].items():
        reasons = ", ".join(
            f"{reason}={count}"
            for reason, count in group["failure_reasons"].items()
        )
        print(
            f"  {group_name}: total={group['total']} "
            f"scanned={group['scanned']} failed={group['failed']} "
            f"average={group['average_score']} "
            f"classes={group['by_class']} reasons=({reasons})"
        )
    print(
        "Dataset: "
        f"dirfast={dataset['dirfast']['rows']} "
        f"coresec={dataset['coresec']['rows']} "
        f"unique_domains={dataset['unique_domains']}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
