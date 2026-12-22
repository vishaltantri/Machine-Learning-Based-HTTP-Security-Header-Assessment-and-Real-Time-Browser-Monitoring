# Study notes

## 2026-12-22: clean full re-scan (fetcher 0.2)

- Run date: `2026-12-22`, from `2026-12-22T06:23:13Z` to
  `2026-12-22T06:30:09Z` (UTC).
- Fetcher version: `0.2` (`HeaderGuard/0.2`). This fetcher follows redirect
  target paths and queries in memory only, checks every hop and stops after
  5 redirects.
- One clean full scan of all 60 study sites ran in a single run.
- Result: 51 sites scanned and 9 sites failed.
- Every scanned site has saved values for the six security headers and
  `Content-Security-Policy-Report-Only` (run 2). Six scanned sites have no
  security header from this set, so their saved value set is empty.
- Earlier study results (run 1: the first full scan and the redirect
  re-scan) are archived, not deleted. They are marked `superseded`.
  - Old reports and attempts stay in the database with `superseded = 1`.
  - Old site results are copied to `study_sites_archive` (60 rows:
    51 scanned, 9 failed).
- Only the new run (run 2, active) feeds the dashboard, `/stats` and the
  summary tables.

## 2026-12-22: redirect re-scan after fetcher fix (superseded)

- The fetcher now keeps the redirect target's path and query in memory only.
  It does not store, log or return them. Each hop still gets the full SSRF
  check and the 5-hop limit.
- Before this fix, the fetcher requested `/` on every hop. The server for
  `www.keralauniversity.ac.in` redirects `/` to a relative path (`home`), so
  the old fetcher asked for `/` again and looped.
- Only the five sites that failed with `connection` / `too_many_redirects`
  were re-scanned. The other study sites were not re-scanned.
  - `www.bhu.ac.in`
  - `www.iari.res.in`
  - `www.jssuni.edu.in`
  - `www.keralauniversity.ac.in`
  - `cag.gov.in`
- All five re-scans finished with status 200.
- Re-scan window: `2026-12-22T06:11:48Z` to `2026-12-22T06:12:18Z`.
- Study scans from this date save the values of the six security headers and
  `Content-Security-Policy-Report-Only`, so scores can be recalculated if the
  rubric changes. Earlier study scans have no saved header values.
- No cookie values, other header values, full URLs, paths or query strings are
  stored.
