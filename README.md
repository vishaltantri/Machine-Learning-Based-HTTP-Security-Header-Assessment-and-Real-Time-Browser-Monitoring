# HeaderGuard

HeaderGuard checks a website's HTTP security response headers and says what is
missing or weak. It gives a score out of 100 and explains each finding.

It has four parts:

1. A rule engine (`core/`) that reads header values, gives a score out of 100
   and explains each finding. Scores and findings come only from `core/`.
2. A FastAPI backend (`backend/`) that fetches URLs safely, checks the redirect
   chain and the TLS certificate, checks cookie flags, and saves reports.
3. A React web app (`frontend/`) with an analyzer, a before/after compare page,
   a dashboard, a dataset explorer and a printable report page.
4. A Chrome extension (`extension/`) that checks the security headers of the
   page you visit. Extension checks are never saved.

The repo also has a small study (`study/`) of Indian university and government
homepages, and a local Nginx demo with weak and strong header configurations
(`demo/`).

HeaderGuard does not store or send cookie values, full URLs (path or query) or
page content. It keeps cookie names and flags only.

## Requirements

- Python 3.11 or newer (tested on Python 3.14)
- Node.js 22 and npm (tested on Node 22.22 and npm 10.9)
- Nginx (needed only for the demo pages; tested on nginx 1.28)
- Google Chrome (needed only for the extension)
- SQLite is part of Python's standard library, so no extra install is needed.

## Setup from a fresh clone

```bash
git clone <repository-url> headerguard-starter
cd headerguard-starter
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cd frontend
npm ci
cd ..
```

This prepares the backend virtual environment and the frontend packages. The
database is created on first use at `data/headerguard.db`. The raw dataset
files and the database are not in the repo; they are ignored by git.

## Run the demo

Run each command from the repo root unless stated otherwise. Use four
terminals, or run the long steps in the background.

### 1. Demo Nginx pages

The demo folder has two local pages:

- `http://127.0.0.1:8080` - weak headers (score 0, class weak)
- `http://127.0.0.1:8081` - strong headers (score 100, class good)

Start Nginx from the `demo` folder so the relative includes work:

```bash
cd demo
nginx -p "$PWD" -c nginx.conf
```

Check the pages with `curl -I http://127.0.0.1:8080/` and
`curl -I http://127.0.0.1:8081/`.

Reload after you change a config file:

```bash
cd demo
nginx -p "$PWD" -c nginx.conf -s reload
```

Stop the demo Nginx:

```bash
cd demo
nginx -p "$PWD" -c nginx.conf -s stop
```

### 2. API

The fetcher blocks local and private addresses by default. To allow the two
demo pages, set the development-only setting to the exact demo addresses:

```bash
export HEADERGUARD_DEMO_ADDRESS=127.0.0.1:8080,127.0.0.1:8081
.venv/bin/python -m backend.main
```

The API listens on `http://127.0.0.1:8000`. Without
`HEADERGUARD_DEMO_ADDRESS`, scans of the demo pages fail with
`blocked_address` (HTTP 403).

Options:

- `HEADERGUARD_DB` - SQLite database path (default `data/headerguard.db`).
- `HEADERGUARD_PORT` - API port (default `8000`). The bind address is always
  `127.0.0.1`.
- `HEADERGUARD_ALLOWED_ORIGINS` - comma-separated browser origins. The default
  is `http://127.0.0.1:5173` and the extension origin
  `chrome-extension://odhcdmcnhfhnomjeiaoiaimdooghjlii`. A wildcard is never
  allowed.

The API contract is in `docs/api.md`.

### 3. Web app

In a second terminal:

```bash
cd frontend
npm run dev
```

Open `http://127.0.0.1:5173`.

- Analyzer (`#/analyze`): paste headers or enter a URL and scan it.
- Compare (`#/compare`): compare a weak and a strong page side by side.
- Dashboard (`#/dashboard`): saved totals and the study group totals.
- Dataset Explorer (`#/dataset`): the filtered DirFast and CoreSec rows.

The app reads the API at `http://127.0.0.1:8000` by default. Set
`VITE_API_BASE_URL` before `npm run dev` to change it.

### 4. Chrome extension

1. Open `chrome://extensions` and turn on Developer mode.
2. Click "Load unpacked" and select the `extension` folder.
3. Start the API first (see step 2).
4. Open any `http` or `https` page and reload it. The extension reads the
   response headers for the main page, strips cookie values, and sends only
   the hostname, security headers and cookie flags to `POST /analyze` with
   `source: "extension"`. The result is not saved.
5. Click the HeaderGuard toolbar icon to open the popup with the score,
   findings, fixes and cookie flags. The badge shows the score, `?` when the
   page status is not assessed, or `!` when the API is not running.

The extension ID is pinned to
`odhcdmcnhfhnomjeiaoiaimdooghjlii`. The `key` field in
`extension/manifest.json` is the public key that pins this ID. It is not a
private key.

### Optional: load datasets and run the study

```bash
.venv/bin/python -m study.datasets
```

This downloads the raw files into `data/raw/` (not committed), keeps only the
filtered rows, loads them into SQLite and rebuilds the summary tables. The
saved snapshot used for this report (downloaded 2026-12-21) has 370 DirFast
rows, 526 CoreSec rows, 107 domains in both, and 789 unique domains. DirFast
updates daily, so a new download can have different counts.

Scan all 60 study sites one at a time with a pause (about 7 minutes):

```bash
.venv/bin/python -u -m study.scan --db data/headerguard.db --pause 3
```

The scan archives earlier study results (marks them superseded, does not
delete them) and only the new run feeds the dashboard, `/stats` and the
summary tables. Failed sites are recorded with a failure reason and are never
filled with made-up values.

Rebuild the summary tables from saved scans in one command:

```bash
.venv/bin/python -m study.summarise
```

This recomputes and prints the group totals from the saved database rows. It
does not scan any site. On a fresh clone with no data, it rebuilds empty
tables and reports zero totals.

## Run all tests

From the repo root:

```bash
# Backend and study tests
.venv/bin/python -m pytest

# Frontend tests
cd frontend && npm test && cd ..

# Extension tests
node --test extension/tests/*.test.mjs

# Frontend production build
cd frontend && npm run build && cd ..
```

The backend tests use a temporary database in most cases. They do not need
network access. The frontend tests use Vitest with jsdom. The extension tests
use Node's built-in test runner.

## Credits and data sources

This project uses two public datasets. The raw downloads are not committed.

| Dataset | Source | Licence | Date downloaded | Data date | Kept rows |
| --- | --- | --- | --- | --- | --- |
| DirFast daily set | https://pseo.rovy.tech/dataset/ | CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/) | 2026-12-21 | snapshot `2026-12-20T20:24:58Z` | 370 of 448 (rows where `http_blocked` is false) |
| CoreSec top 1,000 | https://coresec.io/data/security-headers-top-1000-2026 | Free to use with attribution and a link | 2026-12-21 | measured 2026-12-14 | 526 of 1,000 (rows with a 2xx HTTP status) |

Attribution:

- DirFast, daily HTTP security header dataset, https://pseo.rovy.tech/dataset/,
  licensed under CC BY 4.0, downloaded 2026-12-21.
- CoreSec, Security Headers Top 1000 (2026),
  https://coresec.io/data/security-headers-top-1000-2026, free to use with
  attribution and a link, downloaded 2026-12-21.

We scored both datasets with our own rubric. The DirFast grade is kept
separately as `dataset_grade`. Domains that appear in both datasets are
counted once in the combined view: 107 domains overlap, and 789 domains are
unique.

## Limitations

- **Homepage-only checks.** A scan fetches one page per site, the homepage
  root. It does not check subpages, login pages, application paths or APIs. A
  site can have good headers on one page and weak headers on another.
- **One location and one time.** The study scans ran from one network location
  on one day (2026-12-22, fetcher version 0.2). Results can differ by location,
  CDN node, time of day or server changes. These results are a snapshot, not a
  continuous measurement.
- **Our own rubric.** The score comes from our own rubric, based on OWASP and
  MDN guidance. It is not an official standard. Other tools and rubrics can
  give different scores for the same headers. A weak score means headers are
  missing or weak under this rubric, not that the site is unsafe in every
  sense.
- **51 of 60 sites scanned.** 9 of the 60 study sites failed and are counted
  as failed, not scored: 1 DNS failure, 5 TLS certificate or handshake
  failures, and 3 non-2xx responses (including refusals and error pages).
  Failed sites stay in the failed count and are never replaced with made-up
  values. Group averages cover only the 51 scanned sites.
- **Certificate and refusal failures.** A TLS failure means the certificate
  or handshake did not pass the checks. A refusal or non-2xx response means
  the server did not return a normal page. These are error results. No report
  is made for those sites, and we do not claim any row was manually verified.
- **No proof of exploitability.** A missing or weak header means one browser
  protection is not switched on. It does not prove that a site is vulnerable
  or that an attack would work. Header checks are one small part of a security
  review, not a penetration test.
- **No cookie values, paths or page content.** HeaderGuard keeps only header
  values that the rubric needs, cookie names and flags, hostnames and redirect
  hops. It does not read or store page content, full URLs or cookie values.

## Repository contents and secrets

- No private key is committed. `extension/manifest.json` contains a public
  key only, used to pin the extension ID.
- No database is committed. `*.db` and the `data/` folder are in `.gitignore`.
- No raw dataset file is committed. Raw downloads go to `data/raw/` and are
  ignored by git. `study/sites.csv` is our own list of 60 study homepages, not
  a raw dataset download.
- `.env`, `.venv/`, `node_modules/`, `dist/` and Python caches are also
  ignored.

## Who can run what

- `docs/plan.md` - the build plan and scoring rubric.
- `docs/api.md` - the API contract.
- `study/notes.md` - study run dates, fetcher versions and archive notes.
- `demo/demo-script.md` - the steps for the live demo.
- `AGENTS.md` - rules for coding agents.
