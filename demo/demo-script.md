# HeaderGuard demo script

Steps follow the demo script in `docs/plan.md`. Run all commands from the
repo root unless a step says otherwise.

Before you start:

- Start the demo Nginx (`cd demo && nginx -p "$PWD" -c nginx.conf`).
- Start the API with demo pages allowed:
  `export HEADERGUARD_DEMO_ADDRESS=127.0.0.1:8080,127.0.0.1:8081` then
  `.venv/bin/python -m backend.main`.
- Start the web app (`cd frontend && npm run dev`) and open
  `http://127.0.0.1:5173`.
- Load the unpacked extension from `extension/` in Chrome.

## 1. Scan the weak page

In the web app Analyzer, enter `http://127.0.0.1:8080` and click Scan.

Show:

- Score 0 and class Weak.
- All six findings: missing or weak CSP, HSTS `max-age=0`, invalid framing
  value `ALLOW-FROM`, missing X-Content-Type-Options, `unsafe-url` referrer
  policy and missing Permissions-Policy.
- The fix snippets and the warning about testing a CSP in report-only mode
  first.

## 2. Copy a suggested Nginx line and reload

1. Open `demo/weak.conf`.
2. Copy a suggested Nginx line from a finding in the app into the weak
   configuration. For example, replace the weak X-Frame-Options line with the
   suggested line, or add the suggested header line.
3. Reload Nginx:

```bash
cd demo
nginx -p "$PWD" -c nginx.conf -s reload
cd ..
```

## 3. Scan again and show before and after scores

Scan `http://127.0.0.1:8080` again and show the new score and the fewer
findings. Then open the Compare page (`#/compare`) and compare the weak page
`http://127.0.0.1:8080` with the strong page `http://127.0.0.1:8081`.

Show that the strong page scores 100 and has no findings. Show that the
report page (`#/report/<id>`) can be printed.

To restore the weak demo for the next run, undo your edit to `demo/weak.conf`
and reload Nginx again.

## 4. Visit a real site and show the extension popup

1. In Chrome, open any real `https` site and reload the page.
2. Show the header badge with the score.
3. Click the HeaderGuard icon and show the popup: score, class, findings,
   fixes and cookie flags.
4. Say that the extension checks the current page only, strips cookie values
   before sending, and does not save extension checks.

## 5. Show a real redirect chain and certificate details

In the web app Analyzer, scan a real site that redirects from `http` to
`https` (for example `example.com` or a site from the study).

Show:

- Each redirect hop: scheme, host, port and status. Hops never include a path
  or query string.
- TLS details: version, issuer, subject, valid from, valid until and days
  until expiry.
- That a failed certificate or a non-2xx final response returns an error and
  saves no report.

## 6. Present the study findings and limits

Open the Dashboard (`#/dashboard`). Show the current study run totals (run 2,
fetcher 0.2, scanned 2026-12-22):

- 60 sites total, 51 scanned, 9 failed.
- University group: 30 total, 25 scanned, 5 failed, average score 32.4.
- Government group: 30 total, 26 scanned, 4 failed, average score 65.3.
- Header presence over the 51 scanned sites: CSP 0.5882, HSTS 0.7647,
  X-Frame-Options 0.7647, X-Content-Type-Options 0.8039, Referrer-Policy
  0.6471, Permissions-Policy 0.5686.
- Report group totals only, not named institutions.

State the limits:

- Homepage-only checks; one page per site.
- One location and one day (2026-12-22).
- Our own rubric, not an official standard.
- 51 of 60 sites scanned; 9 failed (1 DNS, 5 TLS, 3 non-2xx).
- Certificate and refusal failures are errors; no report is made for them and
  no row was manually verified.
- No proof of exploitability: a missing header means one browser protection is
  off, not that an attack works.
- Scores and findings come from `core/`; ML is not part of the live verdict.
