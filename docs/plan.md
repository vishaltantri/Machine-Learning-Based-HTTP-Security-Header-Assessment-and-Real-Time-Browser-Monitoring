# HeaderGuard: Detailed Build Plan

## What you are building

HeaderGuard checks a website's HTTP security response headers and says what is missing or weak. It has four parts:

1. A rule engine that reads header values, gives a score out of 100 and explains each finding.
2. An optional ML experiment that compares classifiers on public data and explains them with SHAP.
3. A web app (React and FastAPI).
4. A Chrome extension that assesses each page you visit.

The rule engine gives the verdict; ML is only a measured experiment. The app also checks the HTTP to HTTPS redirect chain, the TLS certificate and cookie flags, suggests fixes, and includes a small study of Indian university and government homepages.

## Data (checked 21 December 2026)

| Point | DirFast daily set | CoreSec top 1,000 |
| --- | --- | --- |
| Rows | 448, of which 370 not blocked | 1,000, of which 689 answered |
| Header values | In latest.jsonl (CSV has names only) | In the CSV |
| Labels | Grade and score over 6 headers | None |
| Measured | Daily, changes over time | 14 December 2026 |
| Licence | CC BY 4.0 | Free with attribution and link |

Sources: https://pseo.rovy.tech/dataset/ and https://coresec.io/data/security-headers-top-1000-2026

- Keep only 2xx rows from CoreSec (526).
- Drop DirFast rows where http_blocked is true.
- Remove domains that appear in both. Expect fewer than 900 usable rows.
- Download once and save the snapshot date.

## The labelling problem and experiments

A model trained on the same facts the rules read only copies the rules, so run three experiments.

| Experiment | Model input | Target | What it shows |
| --- | --- | --- | --- |
| E1 Sanity check | All parsed header features | Rubric class | Models can recover the rules |
| E2 Main result | Only whether each header is present | Rubric class | How far presence checking misleads |
| E3 External check | Rubric scores on DirFast rows | DirFast's grade | Agreement with an independent rubric (Cohen's kappa) |

For E1 and E2, run cross-validation, and also train on CoreSec and test on DirFast.

## Scoring rubric

A proposed starting point. Fix it before training and cite OWASP and MDN for each rule.

| Header | Points | Full marks | Partial | Zero |
| --- | --- | --- | --- | --- |
| Content-Security-Policy | 30 | 30: scripts restricted, no 'unsafe-eval', objects blocked | 15: one weakness | 0: missing, report-only, unsafe script sources, or no script directive |
| Strict-Transport-Security | 25 | 25: max-age >= 31536000 | 10: max-age 1 to 31535999 | 0: missing, 0 or unreadable |
| Framing protection | 15 | 15: frame-ancestors 'none', 'self' or exact hosts, or XFO DENY/SAMEORIGIN | 7: a wildcard subdomain in frame-ancestors | 0: anything else, including * and ALLOW-FROM |
| X-Content-Type-Options | 10 | 10: nosniff | None | 0: anything else |
| Referrer-Policy | 10 | 10: no-referrer, same-origin, strict-origin, strict-origin-when-cross-origin | 5: origin, origin-when-cross-origin, no-referrer-when-downgrade | 0: missing, unsafe-url or unrecognised |
| Permissions-Policy | 10 | 10: restricts at least one feature with () or (self), none set to * | 5: present but does not meet Full | 0: missing or unreadable |

Rules:

- CSP (script-src, falling back to default-src):
  - Zero: missing, report-only, neither directive, or scripts allow `*`, `http:`, `https:`, `data:`, or `'unsafe-inline'` without a nonce or hash.
  - Partial: not zero, but has `'unsafe-eval'`, or objects are not blocked.
  - Full: neither problem.
  - With `'strict-dynamic'` plus a nonce or hash, ignore host sources, scheme sources and `'unsafe-inline'`.
  - Browsers enforce every CSP policy: repeated headers and comma-separated policies all apply. Report-only policies are ignored.
  - A weakness (unsafe scripts, `'unsafe-eval'` or unblocked objects) counts only if no enforced policy blocks it.
- HSTS:
  - Full: max-age >= 31536000. Partial: 1 to 31535999.
  - Zero: missing, 0 or unreadable.
- Framing (frame-ancestors overrides X-Frame-Options):
  - Full: `'none'`, `'self'`, exact hosts, or XFO DENY/SAMEORIGIN.
  - Partial: a wildcard subdomain in frame-ancestors.
  - Zero: anything else, including `*` and ALLOW-FROM.
  - When several enforced policies have frame-ancestors, the strictest one counts.
- Referrer-Policy (use the last recognised value):
  - Full: no-referrer, same-origin, strict-origin, strict-origin-when-cross-origin.
  - Partial: origin, origin-when-cross-origin, no-referrer-when-downgrade.
  - Zero: missing, unsafe-url or unrecognised.
- Permissions-Policy:
  - Full: restricts at least one feature with () or (self), none set to *.
  - Partial: present but does not meet Full.
  - Zero: missing or unreadable.

Classes: Good 70 to 100, Needs review 40 to 69, Weak below 40.

CSP details: browsers ignore 'unsafe-inline' when a nonce or hash is also present, and a report-only policy blocks nothing.

## Architecture

```mermaid
flowchart LR
  E[Chrome extension] -->|security headers and cookie flags| A[FastAPI]
  W[React app] -->|URL or pasted headers| A
  A --> F[Safe fetcher: redirects and TLS]
  F --> X[Target website]
  A --> R[Rule engine and fix suggestions]
  A --> S[(SQLite)]
  D[Datasets and study scans] --> S
  D --> M[Optional ML experiment]
```

```text
headerguard/
  AGENTS.md    rules every coding agent reads first
  docs/        plan.md, api.md
  core/        parser.py, rules.py, cookies.py, fixes.py
  backend/     main.py, fetcher.py, tls.py, db.py, schemas.py
  frontend/    React app
  extension/   manifest.json, background.js, popup.html, popup.js
  study/       sites.csv, scan.py, summarise.py
  ml/          prepare.py, train.py, evaluate.py
  demo/        Nginx weak.conf and strong.conf
  tests/
```

## Build phases

Give your agent one phase at a time. Commit after each, and move on only when its check passes.

### Phase 0: Setup and contracts

- Create the repo, folders, AGENTS.md and a test command.
- Write docs/api.md with example request and response JSON for every endpoint.
- Check: the empty test run passes, and you have approved api.md.

> Prompt: Do Phase 0 from docs/plan.md. Write no feature code. Show me api.md for approval.

### Phase 1: Rule engine

- Parse header names case-insensitively, repeated headers and CSP directives.
- Return score, class and findings using the rubric.
- Check: tests cover missing, weak and strong values for all six headers.

> Prompt: Do Phase 1. Write the tests from the scoring rubric first, then core/parser.py and core/rules.py.

### Phase 2: Fix suggestions and cookie flags

- For each finding, give a short reason and an Nginx, Apache and Express snippet.
- Flag cookies missing Secure, HttpOnly or an explicit SameSite. Findings only; the score does not change.
- Keep cookie names and flags, never values.
- Warn that a copied CSP can break a site and should be tried in report-only mode first.
- Check: every finding has a fix, and no cookie value appears in any output.

> Prompt: Do Phase 2. Add core/fixes.py and core/cookies.py with tests. Cookie values must be discarded at parsing.

### Phase 3: Demo server and backend

- Set up local Nginx pages with weak and strong configurations.
- Fetch a typed URL and record every redirect hop, starting from http://.
- Report TLS version, certificate issuer and days until expiry.
- Protect against SSRF: only HTTP and HTTPS on ports 80 and 443, block local and private IP addresses on every hop, connect to the checked address, stop after 5 redirects and set a timeout.
- Allow the demo server's exact address through a development-only setting.
- Check: private addresses and redirects to them are refused, and API tests pass.

| Endpoint | Purpose |
| --- | --- |
| POST /analyze | Assess supplied headers and cookie flags |
| POST /scan | Fetch a URL; add redirect and TLS results |
| GET /assessments/{id} | One saved report |
| GET /stats | Dashboard and study numbers |
| GET /dataset | Filtered dataset records |

> Prompt: Do Phase 3 following docs/api.md. Write the SSRF tests before the fetcher.

### Phase 4: Web app

- Build the analyzer first: paste headers or enter a URL.
- Show score, findings, redirect chain, TLS details, cookie flags and fix snippets with a copy button.
- Add a before and after comparison, then a printable report page.
- Check: results match the API, and the weak and strong demo pages compare correctly.

> Prompt: Do Phase 4 using only the API in docs/api.md. Do not recalculate any score in the frontend.

### Phase 5: Chrome extension

- Manifest V3; observe webRequest.onHeadersReceived for main pages only, without blocking.
- Request responseHeaders and extraHeaders; the second is needed to see Set-Cookie.
- Strip cookie values inside the extension. Send only hostname, security headers and cookie flags.
- Store results per tab in chrome.storage.session and show a badge and popup.
- Check: five real sites match the web app, and the network log shows no cookie values or full URLs.

> Prompt: Do Phase 5. Follow the privacy rules in AGENTS.md and tell me how to verify what is sent.

### Phase 6: Datasets and mini study

- Load the two public datasets into the database, filtered as above.
- List 50 to 100 Indian university and government homepages in study/sites.csv.
- Scan each once, slowly, and record the date and failures.
- Build the Dashboard and Dataset Explorer. Report group totals rather than ranking named institutions.
- Check: one command reproduces the summary tables from saved scans.

> Prompt: Do Phase 6. Do not replace failed scans with made-up values. Exclude error and block pages and count them separately.

### Phase 7: ML experiment (only if required)

- Run E1, E2 and E3.
- Start with majority-class and logistic-regression baselines, then Decision Tree, Random Forest, XGBoost, SVM and KNN.
- Use stratified 5-fold cross-validation; report macro-F1 and confusion matrices, with SHAP for the best tree model.
- Check: results reproduce with a fixed seed.

> Prompt: Do Phase 7 in ml/ only. The live app must keep using the rule engine for its verdict.

### Phase 8: Testing and report

- Test from a fresh clone and write the README.
- State the limits: homepage-only checks, one measurement location, your own rubric, no proof of exploitability.
- Check: you can run the demo and explain each module without the agent.

> Prompt: Do Phase 8. Run all tests from a clean setup, list what fails and do not hide it.

## Demo script

1. Scan the weak page and show the score and findings.
2. Copy a suggested Nginx line into the weak configuration and reload Nginx.
3. Scan again and show before and after scores.
4. Visit a real site and show the extension popup.
5. Show a real redirect chain and certificate details.
6. Present your study findings and state the limits.

## Questions to expect

- Does a missing header mean the site is vulnerable? No. It means one browser protection is not switched on.
- What is the networking content? HTTP, redirects, TLS, certificates, response headers, cookies and browser enforcement.
- How is this different from existing scanners? The core checks are not new; your work is the implementation, browser integration and your own study.
- Why ML, if you include it? To measure how much is missed by checking only whether headers exist.

## Still to decide

- Deadline and review dates.
- Whether machine learning is required. If not, skip Phase 7.
- Whether faculty requires MySQL or a set report format.
- If time is short, finish Phases 0 to 5 first, leaving out the TLS check.
