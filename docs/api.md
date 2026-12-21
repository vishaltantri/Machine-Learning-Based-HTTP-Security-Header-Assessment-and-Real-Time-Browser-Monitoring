# HeaderGuard API

This file is the contract between the backend, the React app and the Chrome extension. The backend follows it. Do not change it without approval.

## Conventions

- Base URL (development): `http://127.0.0.1:8000`.
- All requests and responses use JSON, except `GET /dataset`, which also uses JSON.
- Timestamps are UTC in ISO 8601 format, for example `2026-12-21T12:00:00Z`.
- Scores come only from `core/`. No client recalculates a score.
- Never send or store cookie values, full URLs (with path or query) or page content. Reports keep only `hostname`, cookie names and cookie flags.
- Header names are case-insensitive. The API returns the canonical spelling.

### Score classes

| Class value | Label | Score |
| --- | --- | --- |
| `good` | Good | 70 to 100 |
| `needs_review` | Needs review | 40 to 69 |
| `weak` | Weak | 0 to 39 |

### Assessment object

Every full report has this shape:

```json
{
  "id": 42,
  "created_at": "2026-12-21T12:00:00Z",
  "source": "scan",
  "hostname": "example.com",
  "score": 70,
  "class": "good",
  "findings": [
    {
      "id": "csp.missing",
      "header": "Content-Security-Policy",
      "severity": "high",
      "points_lost": 30,
      "message": "Content-Security-Policy is missing.",
      "reason": "Without a CSP, browsers allow scripts from any source.",
      "fix": {
        "nginx": "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'\" always;",
        "apache": "Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'\"",
        "express": "app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"], baseUri: [\"'self'\"] } }));",
        "warning": "Test a new CSP in report-only mode first. A wrong policy can break the site."
      }
    }
  ],
  "cookies": [
    {
      "name": "session",
      "secure": true,
      "http_only": true,
      "same_site": "Lax",
      "findings": []
    }
  ],
  "redirects": [
    {
      "hop": 1,
      "scheme": "http",
      "host": "example.com",
      "port": 80,
      "status": 301,
      "location_scheme": "https",
      "location_host": "example.com"
    },
    {
      "hop": 2,
      "scheme": "https",
      "host": "example.com",
      "port": 443,
      "status": 200,
      "location_scheme": null,
      "location_host": null
    }
  ],
  "tls": {
    "version": "TLSv1.3",
    "issuer": "Let's Encrypt",
    "subject": "example.com",
    "valid_from": "2026-11-01T00:00:00Z",
    "valid_until": "2027-01-30T00:00:00Z",
    "days_until_expiry": 40
  }
}
```

Notes:

- `source` is `"scan"` (from `POST /scan`) or `"manual"` (from `POST /analyze`).
- `hostname` is `null` when the client did not supply one to `POST /analyze`.
- `points_lost` is `0` for cookie findings. Cookie findings do not change the score.
- `findings` is empty when all checks pass.
- `cookies` never contains a `value` field.
- `cookies[].findings` lists flags to add, for example `"missing_secure"`, `"missing_http_only"`, `"missing_same_site"`. `same_site` is `null` when the cookie has no explicit `SameSite` flag.
- `redirects` is `[]` and `tls` is `null` for `POST /analyze` and for `GET /assessments/{id}` when the report came from `POST /analyze`.
- A hop records only scheme, host, port and redirect target. It never records a full URL or path.
- `tls` may be `null` for a scan when the final page is plain HTTP.

### Error object

All errors use this shape:

```json
{
  "error": {
    "code": "blocked_address",
    "message": "The address is not a public address."
  }
}
```

| HTTP status | Code | When |
| --- | --- | --- |
| 400 | `invalid_url` | URL syntax is wrong, or scheme is not HTTP or HTTPS |
| 403 | `blocked_address` | Target or a redirect target is a private, local, or link-local address, or the port is not 80 or 443 |
| 404 | `not_found` | Assessment id does not exist |
| 409 | `too_many_redirects` | More than 5 redirects |
| 422 | `validation_error` | Request body does not match the schema |
| 502 | `fetch_failed` | Target did not answer, or DNS failed |
| 504 | `timeout` | Fetch timed out |

## Endpoints

### POST /analyze

Assesses supplied security headers and cookie flags. The result is saved and returned.

Request:

```json
{
  "hostname": "example.com",
  "headers": [
    ["Strict-Transport-Security", "max-age=31536000; includeSubDomains"],
    ["X-Frame-Options", "DENY"],
    ["X-Content-Type-Options", "nosniff"],
    ["Referrer-Policy", "strict-origin-when-cross-origin"]
  ],
  "cookies": [
    {
      "name": "session",
      "secure": true,
      "http_only": true,
      "same_site": "Lax"
    }
  ]
}
```

Request fields:

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `hostname` | string or null | no | Hostname only, no scheme, path or port |
| `headers` | array of `[name, value]` pairs | yes | Repeated header names are allowed. Can be empty |
| `cookies` | array of cookie flag objects | no | Default `[]`. Objects have `name`, `secure`, `http_only`, `same_site` only. Do not send values |

Response `200 OK`: an [assessment object](#assessment-object) with `source: "manual"`, `redirects: []` and `tls: null`.

```json
{
  "id": 41,
  "created_at": "2026-12-21T12:00:00Z",
  "source": "manual",
  "hostname": "example.com",
  "score": 60,
  "class": "needs_review",
  "findings": [
    {
      "id": "csp.missing",
      "header": "Content-Security-Policy",
      "severity": "high",
      "points_lost": 30,
      "message": "Content-Security-Policy is missing.",
      "reason": "Without a CSP, browsers allow scripts from any source.",
      "fix": {
        "nginx": "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'\" always;",
        "apache": "Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'\"",
        "express": "app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"], baseUri: [\"'self'\"] } }));",
        "warning": "Test a new CSP in report-only mode first. A wrong policy can break the site."
      }
    },
    {
      "id": "permissions_policy.missing",
      "header": "Permissions-Policy",
      "severity": "low",
      "points_lost": 10,
      "message": "Permissions-Policy is missing.",
      "reason": "Without a policy, the browser allows features like camera and geolocation unless the page limits them.",
      "fix": {
        "nginx": "add_header Permissions-Policy \"geolocation=(), camera=(), microphone=()\" always;",
        "apache": "Header always set Permissions-Policy \"geolocation=(), camera=(), microphone=()\"",
        "express": "app.use(helmet.permittedCrossDomainPolicies());",
        "warning": "Check that the listed features are not needed by the site."
      }
    }
  ],
  "cookies": [
    {
      "name": "session",
      "secure": true,
      "http_only": true,
      "same_site": "Lax",
      "findings": []
    }
  ],
  "redirects": [],
  "tls": null
}
```

### POST /scan

Fetch a URL and assess it. The fetcher starts from `http://` on port 80, records every redirect hop, checks the final HTTPS certificate, and saves the report.

Safety rules for the fetcher:

- Only HTTP and HTTPS, only ports 80 and 443.
- Block local, private, and link-local addresses on every hop.
- Connect to the address that was checked.
- Stop after 5 redirects.
- Set a request timeout.
- The demo server address is allowed only by a development-only setting.

Request:

```json
{
  "url": "example.com"
}
```

`url` may be a bare hostname, or a URL with `http://` or `https://`. The server always starts at `http://` with the given hostname and default port 80, as the plan requires. Any path or query in the request is ignored. The server does not return or store paths or query strings.

Response `200 OK`: an [assessment object](#assessment-object) with `source: "scan"`.

```json
{
  "id": 42,
  "created_at": "2026-12-21T12:00:00Z",
  "source": "scan",
  "hostname": "example.com",
  "score": 60,
  "class": "needs_review",
  "findings": [
    {
      "id": "csp.missing",
      "header": "Content-Security-Policy",
      "severity": "high",
      "points_lost": 30,
      "message": "Content-Security-Policy is missing.",
      "reason": "Without a CSP, browsers allow scripts from any source.",
      "fix": {
        "nginx": "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'\" always;",
        "apache": "Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'\"",
        "express": "app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"], baseUri: [\"'self'\"] } }));",
        "warning": "Test a new CSP in report-only mode first. A wrong policy can break the site."
      }
    },
    {
      "id": "permissions_policy.missing",
      "header": "Permissions-Policy",
      "severity": "low",
      "points_lost": 10,
      "message": "Permissions-Policy is missing.",
      "reason": "Without a policy, the browser allows features like camera and geolocation unless the page limits them.",
      "fix": {
        "nginx": "add_header Permissions-Policy \"geolocation=(), camera=(), microphone=()\" always;",
        "apache": "Header always set Permissions-Policy \"geolocation=(), camera=(), microphone=()\"",
        "express": "app.use(helmet.permittedCrossDomainPolicies());",
        "warning": "Check that the listed features are not needed by the site."
      }
    }
  ],
  "cookies": [
    {
      "name": "session",
      "secure": true,
      "http_only": true,
      "same_site": "Lax",
      "findings": []
    }
  ],
  "redirects": [
    {
      "hop": 1,
      "scheme": "http",
      "host": "example.com",
      "port": 80,
      "status": 301,
      "location_scheme": "https",
      "location_host": "example.com"
    },
    {
      "hop": 2,
      "scheme": "https",
      "host": "example.com",
      "port": 443,
      "status": 200,
      "location_scheme": null,
      "location_host": null
    }
  ],
  "tls": {
    "version": "TLSv1.3",
    "issuer": "Let's Encrypt",
    "subject": "example.com",
    "valid_from": "2026-11-01T00:00:00Z",
    "valid_until": "2027-01-30T00:00:00Z",
    "days_until_expiry": 40
  }
}
```

Errors: see the [error object](#error-object) table. Example `403`:

```json
{
  "error": {
    "code": "blocked_address",
    "message": "The address is not a public address."
  }
}
```

### GET /assessments/{id}

Return one saved report.

Response `200 OK`: an [assessment object](#assessment-object).

```json
{
  "id": 42,
  "created_at": "2026-12-21T12:00:00Z",
  "source": "scan",
  "hostname": "example.com",
  "score": 100,
  "class": "good",
  "findings": [],
  "cookies": [],
  "redirects": [],
  "tls": null
}
```

Error `404`:

```json
{
  "error": {
    "code": "not_found",
    "message": "Assessment 999 not found."
  }
}
```

### GET /stats

Return dashboard and study totals. It reports group totals only, never a ranking of named institutions.

Response `200 OK`:

```json
{
  "assessments": {
    "total": 120,
    "by_source": {
      "scan": 100,
      "manual": 20
    },
    "by_class": {
      "good": 20,
      "needs_review": 50,
      "weak": 50
    },
    "average_score": 54.2
  },
  "header_presence": {
    "Content-Security-Policy": 0.30,
    "Strict-Transport-Security": 0.45,
    "X-Frame-Options": 0.80,
    "X-Content-Type-Options": 0.85,
    "Referrer-Policy": 0.42,
    "Permissions-Policy": 0.10
  },
  "study": {
    "total_sites": 74,
    "scanned": 70,
    "failed": 4,
    "by_group": {
      "university": {
        "total": 40,
        "scanned": 38,
        "failed": 2,
        "average_score": 48.1,
        "by_class": {
          "good": 5,
          "needs_review": 15,
          "weak": 18
        }
      },
      "government": {
        "total": 34,
        "scanned": 32,
        "failed": 2,
        "average_score": 52.4,
        "by_class": {
          "good": 6,
          "needs_review": 12,
          "weak": 14
        }
      }
    }
  },
  "dataset": {
    "dirfast": {
      "rows": 370
    },
    "coresec": {
      "rows": 526
    },
    "unique_domains": 896
  }
}
```

Notes:

- `header_presence` values are fractions from 0 to 1, based on saved `scan` assessments.
- `study.by_group` totals count scans from the saved mini study. Failed scans stay in `failed` and are not replaced with made-up values.
- All counts are real database values. The numbers above are examples only.

### GET /dataset

Return filtered records from the two public datasets. One page at a time.

Query parameters:

| Name | Type | Default | Notes |
| --- | --- | --- | --- |
| `source` | `dirfast` or `coresec` | all | Filter by dataset |
| `class` | `good`, `needs_review` or `weak` | all | Filter by rubric class. CoreSec rows have no rubric class, so they are excluded when this is set |
| `limit` | integer, 1 to 200 | 50 | Page size |
| `offset` | integer, 0 or more | 0 | Rows to skip |

Response `200 OK`:

```json
{
  "total": 896,
  "limit": 50,
  "offset": 0,
  "items": [
    {
      "domain": "example.edu",
      "source": "dirfast",
      "measured_on": "2026-12-14",
      "score": 62,
      "class": "needs_review",
      "dataset_grade": "B",
      "headers": {
        "Content-Security-Policy": null,
        "Strict-Transport-Security": "max-age=86400",
        "X-Frame-Options": "SAMEORIGIN",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": null
      }
    }
  ]
}
```

Notes:

- `domain` is a hostname only. No full URLs.
- `score` and `class` are our rubric values. They are `null` when a row has no header values to score.
- `dataset_grade` is the grade from the source dataset, or `null` when the dataset has no labels (CoreSec has no labels).
- `headers` shows only the six security headers. A missing header is `null`.

Error `422` example:

```json
{
  "error": {
    "code": "validation_error",
    "message": "limit must be between 1 and 200."
  }
}
```
