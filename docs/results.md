# HeaderGuard results

These results come only from the saved database `data/headerguard.db`, the
site list `study/sites.csv` and `study/notes.md`. No new scans were run for
this file. Only the active study run feeds the tables below. No individual
site is named in these tables.

Source IDs such as `S1` point to the exact query or file listed under
[Sources of every number](#sources-of-every-number).

## Dataset counts for our saved snapshot

These are the counts in our saved snapshot, not a fresh download. DirFast
updates daily, so a new download can have different counts.

| Dataset | Kept rows | Data date | Snapshot saved at | Source |
| --- | ---: | --- | --- | --- |
| DirFast | 370 | 2026-12-20T20:24:58Z | 2026-12-21T09:34:51Z | S1, S2 |
| CoreSec | 526 | 2026-12-14 | 2026-12-21T09:34:51Z | S1, S2 |
| Both datasets | 896 rows in total | - | 2026-12-21T09:34:51Z | S1, S2 |
| Domains in both datasets | 107 | - | - | S1 |
| Unique domains | 789 | - | - | S1 |

Notes:

- DirFast rows keep only rows where `http_blocked` is false. CoreSec rows keep
  only rows with a 2xx HTTP status. These filters are in `study/datasets.py`.
- The saved source links in `meta` are https://pseo.rovy.tech/dataset/ for
  DirFast and https://coresec.io/data/security-headers-top-1000-2026 for
  CoreSec. Credits are in `README.md`.

## Study run and sample rule

| Item | Value | Source |
| --- | --- | --- |
| Active study run | Run 2 | S3 |
| Run date | 2026-12-22 (UTC) | S3, `study/notes.md` |
| Scan start | 2026-12-22T06:23:13Z | S3 |
| Scan finish | 2026-12-22T06:30:09Z | S3 |
| Fetcher version | 0.2 | S3, `study/notes.md` |
| Earlier study run | Run 1, marked superseded, not used here | S3 |

Sample list: 60 homepages, 30 university and 30 government (S4). The sample
rule is in `study/sites.csv`:

- University sites: NIRF 2025 (nirfindia.org) and UGC (ugc.gov.in) (S4).
- Government sites: GOI Web Directory (igod.gov.in) (S4).

## Group totals and class counts

| Group | Sites listed | Scanned | Failed | Average score | Good | Needs review | Weak | Source |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| University | 30 | 25 | 5 | 32.4 | 5 | 5 | 15 | S5 |
| Government | 30 | 26 | 4 | 65.3 | 12 | 13 | 1 | S5 |
| All groups | 60 | 51 | 9 | - | 17 | 18 | 16 | S5 |

Average score is the mean score of the scanned sites in that group, out of
100. Failed sites are not scored and do not enter the average.

## Failure counts by reason

| Group | dns | timeout | connection | tls | bad_status | Failed | Source |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| University | 1 | 0 | 0 | 2 | 2 | 5 | S7 |
| Government | 0 | 0 | 0 | 3 | 1 | 4 | S7 |
| All groups | 1 | 0 | 0 | 5 | 3 | 9 | S7 |

`tls` is a certificate or TLS handshake failure. `bad_status` is a final
response that is not 2xx, including refusals and error pages. `dns` is a DNS
lookup failure. Failed sites are kept in the failed count and are not
replaced with made-up values.

## Header presence by group

Counts show scanned sites in the active run where the header has any
non-empty value. Fractions are present count divided by scanned sites in that
group, rounded to 4 decimal places (S8). University scanned sites: 25 (S5).
Government scanned sites: 26 (S5). All scanned sites: 51 (S5).

| Header | University present / scanned | University fraction | Government present / scanned | Government fraction | All present / scanned | All fraction | Source |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Content-Security-Policy | 10 / 25 | 0.4000 | 20 / 26 | 0.7692 | 30 / 51 | 0.5882 | S8 |
| Strict-Transport-Security | 14 / 25 | 0.5600 | 25 / 26 | 0.9615 | 39 / 51 | 0.7647 | S8 |
| X-Frame-Options | 13 / 25 | 0.5200 | 26 / 26 | 1.0000 | 39 / 51 | 0.7647 | S8 |
| X-Content-Type-Options | 15 / 25 | 0.6000 | 26 / 26 | 1.0000 | 41 / 51 | 0.8039 | S8 |
| Referrer-Policy | 9 / 25 | 0.3600 | 24 / 26 | 0.9231 | 33 / 51 | 0.6471 | S8 |
| Permissions-Policy | 7 / 25 | 0.2800 | 22 / 26 | 0.8462 | 29 / 51 | 0.5686 | S8 |

## Most common finding in each group

| Group | Most common finding | Meaning | Sites with this finding | Scanned sites | Source |
| --- | --- | --- | ---: | ---: | --- |
| University | `permissions_policy.missing` | Permissions-Policy is missing. | 18 | 25 | S9 |
| Government | `csp.unsafe_script_sources` | The CSP allows unsafe script sources. | 15 | 26 | S9 |

The count is the number of scanned sites in the active run that have this
finding. A site can have more than one finding. The finding names and
meanings come from `core/rules.py`.

## Sources of every number

Run these queries on `data/headerguard.db` with SQLite. The database was
opened read-only for this report.

### S1 - dataset counts

Query:

```sql
SELECT source, COUNT(*) AS rows FROM dataset_records GROUP BY source;
-- dirfast = 370, coresec = 526

SELECT COUNT(*) AS total_rows FROM dataset_records;
-- 896

SELECT COUNT(*) AS unique_domains FROM dataset_records WHERE is_primary = 1;
-- 789

SELECT COUNT(*) AS overlap FROM (
  SELECT domain FROM dataset_records WHERE source = 'dirfast'
  INTERSECT
  SELECT domain FROM dataset_records WHERE source = 'coresec'
);
-- 107
```

Used for: 370 DirFast rows, 526 CoreSec rows, 896 total rows, 789 unique
domains, 107 domains in both datasets.

### S2 - saved snapshot dates and source links

Query:

```sql
SELECT key, value FROM meta
WHERE key IN (
  'dataset_snapshot_saved_at',
  'dirfast_snapshot',
  'coresec_measured_on',
  'dataset_source_dirfast',
  'dataset_source_coresec'
);
```

Values: `dataset_snapshot_saved_at = 2026-12-21T09:34:51Z`,
`dirfast_snapshot = 2026-12-20T20:24:58Z`,
`coresec_measured_on = 2026-12-14`, plus the two dataset page links.

Used for: 2026-12-21T09:34:51Z, 2026-12-20T20:24:58Z, 2026-12-14.

### S3 - active study run

Query:

```sql
SELECT id, started_at, finished_at, status, fetcher_version
FROM study_runs
ORDER BY id;
```

Values: run 2 is `active`, started `2026-12-22T06:23:13Z`, finished
`2026-12-22T06:30:09Z`, fetcher version `0.2`. Run 1 is `superseded`.
`study/notes.md` also records the 2026-12-22 run and fetcher version 0.2.

Used for: run 2, 2026-12-22, 2026-12-22T06:23:13Z, 2026-12-22T06:30:09Z,
fetcher version 0.2, superseded run 1.

### S4 - sample rule and listed site counts

File: `study/sites.csv`. The `group` and `source` columns give 60 rows:
30 `university` and 30 `government`. All 30 university rows cite NIRF 2025
(nirfindia.org) and UGC (ugc.gov.in). All 30 government rows cite GOI Web
Directory (igod.gov.in).

Query:

```sql
SELECT grp, COUNT(*) AS total FROM study_sites GROUP BY grp;
-- university = 30, government = 30
```

Used for: 60 homepages, 30 university sites, 30 government sites, and the
sample sources NIRF 2025, UGC, GOI Web Directory.

### S5 - group totals, averages and class counts

Query:

```sql
SELECT grp, total, scanned, failed, average_score,
       good, needs_review, weak
FROM summary_study_groups
ORDER BY grp;

SELECT total_sites, scanned, failed FROM summary_study;
```

Values:

- university: total 30, scanned 25, failed 5, average_score 32.4,
  good 5, needs_review 5, weak 15
- government: total 30, scanned 26, failed 4, average_score 65.3,
  good 12, needs_review 13, weak 1
- all groups: total_sites 60, scanned 51, failed 9; class totals are the
  sums of the group rows: good 17, needs_review 18, weak 16

These summary tables are rebuilt from saved rows by `study/summarise.py`
(and by `study/scan.py` after a run). The same numbers come from saved rows
joined to non-superseded study assessments:

```sql
SELECT s.grp, s.status, COUNT(*) AS count
FROM study_sites s GROUP BY s.grp, s.status;

SELECT s.grp, a.class, COUNT(*) AS count, AVG(a.score) AS average_score
FROM study_sites s
JOIN assessments a
  ON a.id = s.assessment_id
 AND a.is_study = 1
 AND a.superseded = 0
WHERE s.status = 'scanned'
GROUP BY s.grp, a.class;
```

Used for: listed sites, scanned, failed, average scores 32.4 and 65.3, class
counts 5/5/15, 12/13/1 and 17/18/16, and the scanned denominators 25, 26
and 51.

### S6 - class labels

File: `core/rules.py` (`classify`). Good is 70 to 100, Needs review is 40 to
69, Weak is below 40.

Used for: the class names in the group totals table.

### S7 - failure counts by reason

Query:

```sql
SELECT grp, failure_reason, COUNT(*) AS count
FROM study_sites
WHERE status = 'failed'
GROUP BY grp, failure_reason
ORDER BY grp, failure_reason;
```

Values: university `dns = 1`, `tls = 2`, `bad_status = 2`; government
`tls = 3`, `bad_status = 1`; no `timeout` or `connection` failures. All-group
sums: dns 1, timeout 0, connection 0, tls 5, bad_status 3, failed 9.

The same columns are in `summary_study_groups` (`dns`, `timeout`,
`connection`, `tls`, `bad_status`).

Used for: every failure count and the failed totals 5, 4 and 9.

### S8 - header presence by group

Query:

```sql
SELECT s.grp, s.headers_present
FROM study_sites s
JOIN assessments a
  ON a.id = s.assessment_id
 AND a.is_study = 1
 AND a.superseded = 0
 AND a.study_run_id = 2
WHERE s.status = 'scanned';
```

`headers_present` is a JSON object with one true/false value for each of the
six headers. Count the true values per header and group. Overall values are
the sums of the two group counts. Fractions are the count divided by the
group scanned count (25, 26) or the all-scanned count (51), rounded to 4
decimal places. The overall check in `summary_header_presence` gives the same
fractions: CSP 30/51, HSTS 39/51, X-Frame-Options 39/51, X-Content-Type-Options
41/51, Referrer-Policy 33/51, Permissions-Policy 29/51.

```sql
SELECT header, present, total, fraction
FROM summary_header_presence ORDER BY header;
```

Used for: every count and fraction in the header presence table.

### S9 - most common finding by group

Query:

```sql
SELECT s.grp, a.findings
FROM study_sites s
JOIN assessments a
  ON a.id = s.assessment_id
 AND a.is_study = 1
 AND a.superseded = 0
 AND a.study_run_id = 2
WHERE s.status = 'scanned';
```

For each group, count each finding `id` in the `findings` JSON array of the
saved assessments. The highest counts are university `permissions_policy.missing
= 18` and government `csp.unsafe_script_sources = 15`. The finding meanings
come from the message strings in `core/rules.py`.

Used for: finding counts 18 and 15 in the most common finding table.

### S10 - failed-site handling

Files: `study/notes.md` and `study/scan.py`. Failed sites stay in the failed
count, are not scored, and are never filled with made-up values. The saved
notes record 51 scanned and 9 failed sites for the 2026-12-22 run with fetcher
0.2.

Used for: the explanation under the failure table and the 51/9 note.
