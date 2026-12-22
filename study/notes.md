# Study notes

## 2026-12-22: redirect re-scan after fetcher fix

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
