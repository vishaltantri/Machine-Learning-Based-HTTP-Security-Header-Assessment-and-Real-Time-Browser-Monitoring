# HeaderGuard API

This file is the contract between the backend, the React app and the Chrome extension. The backend follows it. Do not change it without approval.

## Conventions

- Base URL (development): `http://127.0.0.1:8000`.
- All requests and responses use JSON.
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

### Scoring rubric

`points_lost` comes from this rubric.

| Header | Max points | Full marks | Partial marks | Zero |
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

`score` is 100 minus the sum of `points_lost`. `class` follows the score classes above. Cookie findings have `points_lost: 0` and do not change the score.

### Assessment object

Every full report has this shape:

```json
{
  "id": 7,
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

- `source` is `"scan"` (from `POST /scan`), or `"manual"` or `"extension"` (from `POST /analyze`).
- `id` is `null` for `"extension"` assessments. Extension checks are not saved, so browsing history is never stored.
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
| 403 | `blocked_address` | Target or a redirect target is a private, local or link-local address, or uses a port other than 80 or 443 (except the exact development demo address) |
| 404 | `not_found` | Assessment id does not exist |
| 409 | `too_many_redirects` | More than 5 redirects |
| 422 | `validation_error` | Request body does not match the schema |
| 502 | `fetch_failed` | Target did not answer on port 80 or port 443, or DNS failed |
| 502 | `tls_error` | TLS handshake failed, or the certificate is invalid, expired or for another hostname |
| 502 | `bad_status` | The final response status is not 2xx |
| 504 | `timeout` | Fetch timed out |

`tls_error` and `bad_status` are error results only. The API does not score or save a report for either one.

## Endpoints

### POST /analyze

Assesses supplied security headers and cookie flags. A `manual` result is saved and returned. An `extension` result is returned with `id: null` and is not saved.

Request:

```json
{
  "source": "manual",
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
| `source` | `manual` or `extension` | no | Default `manual`. `extension` results are not saved |
| `hostname` | string or null | no | Hostname only, no scheme, path or port |
| `headers` | array of `[name, value]` pairs | yes | Repeated header names are allowed. Can be empty |
| `cookies` | array of cookie flag objects | no | Default `[]`. Objects have `name`, `secure`, `http_only`, `same_site` only. Do not send values |

Response `200 OK`: an [assessment object](#assessment-object) with `source: "manual"`, an `id`, `redirects: []` and `tls: null`.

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
        "express": "app.use((req, res, next) => { res.setHeader(\"Permissions-Policy\", \"geolocation=(), camera=(), microphone=()\"); next(); });",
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

Extension request:

```json
{
  "source": "extension",
  "hostname": "example.com",
  "headers": [
    ["Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'"],
    ["Strict-Transport-Security", "max-age=31536000; includeSubDomains"],
    ["X-Frame-Options", "DENY"],
    ["X-Content-Type-Options", "nosniff"],
    ["Referrer-Policy", "strict-origin-when-cross-origin"],
    ["Permissions-Policy", "geolocation=(), camera=(), microphone=()"]
  ],
  "cookies": [
    {
      "name": "session",
      "secure": true,
      "http_only": false,
      "same_site": null
    }
  ]
}
```

Response `200 OK`: an [assessment object](#assessment-object) with `id: null` and `source: "extension"`. Cookie findings do not change the score.

```json
{
  "id": null,
  "created_at": "2026-12-21T12:00:00Z",
  "source": "extension",
  "hostname": "example.com",
  "score": 100,
  "class": "good",
  "findings": [],
  "cookies": [
    {
      "name": "session",
      "secure": true,
      "http_only": false,
      "same_site": null,
      "findings": ["missing_http_only", "missing_same_site"]
    }
  ],
  "redirects": [],
  "tls": null
}
```

### POST /scan

Fetch a URL and assess it. The fetcher starts from `http://` on port 80, records every redirect hop, checks the final HTTPS certificate, and saves the report.

Safety rules for the fetcher:

- Only HTTP and HTTPS.
- Use port 80 and port 443, except for the exact development demo address. That address is allowed only by a development-only setting.
- Start at `http://` on port 80. If port 80 does not answer, try `https://` on port 443.
- Block local, private and link-local addresses on every hop.
- Connect to the address that was checked.
- Stop after 5 redirects.
- Set a request timeout.

Request:

```json
{
  "url": "example.com"
}
```

`url` may be a bare hostname, or a URL with `http://` or `https://`. The server keeps the port only for the exact development demo address. All other targets use port 80 first; if port 80 does not answer, the server tries `https://` on port 443. When that happens, `redirects` starts with the HTTPS hop on port 443. Any path or query in the request is ignored. The server does not return or store paths or query strings.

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
        "express": "app.use((req, res, next) => { res.setHeader(\"Permissions-Policy\", \"geolocation=(), camera=(), microphone=()\"); next(); });",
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

If the certificate is invalid or expired, the API returns `tls_error`. If the final response is not 2xx, it returns `bad_status`. In both cases the API returns no report.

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

Return one saved report. Only saved reports can be fetched. Extension checks are never saved.

Response `200 OK`: an [assessment object](#assessment-object).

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
        "express": "app.use((req, res, next) => { res.setHeader(\"Permissions-Policy\", \"geolocation=(), camera=(), microphone=()\"); next(); });",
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
        },
        "failure_reasons": {
          "dns": 1,
          "timeout": 0,
          "connection": 1,
          "tls": 0,
          "bad_status": 0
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
        },
        "failure_reasons": {
          "dns": 0,
          "timeout": 0,
          "connection": 0,
          "tls": 2,
          "bad_status": 0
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
    "unique_domains": 874
  }
}
```

Notes:

- `assessments` counts saved reports only. Extension checks are not saved, so they are not counted.
- `header_presence` values are fractions from 0 to 1 and count saved mini study scans only. Demo scans, manual checks and extension checks are not counted.
- `study.by_group` totals count scans from the saved mini study. Failed scans stay in `failed` and are not replaced with made-up values.
- `study.by_group.<group>.failure_reasons` counts failed scans in that group by reason. The keys are always `dns`, `timeout`, `connection`, `tls` and `bad_status`, and the values add up to the group `failed` count. When no study data exists, `study.by_group` is `{}`.
- `dataset.unique_domains` counts each hostname once after removing domains that appear in both datasets. It is smaller than the sum of the two row counts.
- All counts are real database values. The numbers above are examples only.

### GET /dataset

Return filtered records from the two public datasets. One page at a time.

Query parameters:

| Name | Type | Default | Notes |
| --- | --- | --- | --- |
| `source` | `dirfast` or `coresec` | all | Filter by dataset |
| `class` | `good`, `needs_review` or `weak` | all | Filter by our rubric class |
| `limit` | integer, 1 to 200 | 50 | Page size |
| `offset` | integer, 0 or more | 0 | Rows to skip |

Response `200 OK`:

```json
{
  "total": 874,
  "limit": 50,
  "offset": 0,
  "items": [
    {
      "domain": "example.edu",
      "source": "dirfast",
      "measured_on": "2026-12-21",
      "score": 45,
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
    },
    {
      "domain": "example.gov.in",
      "source": "coresec",
      "measured_on": "2026-12-14",
      "score": 25,
      "class": "weak",
      "dataset_grade": null,
      "headers": {
        "Content-Security-Policy": null,
        "Strict-Transport-Security": null,
        "X-Frame-Options": "SAMEORIGIN",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": null,
        "Permissions-Policy": null
      }
    }
  ]
}
```

Notes:

- `domain` is a hostname only. No full URLs.
- `score` and `class` are our rubric values for rows from both datasets.
- `dataset_grade` is the grade from the source dataset, or `null` when the dataset has no labels. CoreSec rows get our `score` and `class` and a `null` `dataset_grade`.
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
