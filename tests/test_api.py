import json
import shutil
import socket
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from backend.fetcher import DEMO_ADDRESS_ENV, FetchSettings
from backend.main import (
    ALLOWED_ORIGINS_ENV,
    DEFAULT_WEB_ORIGIN,
    EXTENSION_ORIGIN,
    allowed_origins_from_env,
    create_app,
)

SECRET = "SUPER_SECRET_COOKIE_VALUE_98765"


@pytest.fixture(autouse=True)
def clear_env(monkeypatch):
    monkeypatch.delenv(DEMO_ADDRESS_ENV, raising=False)
    monkeypatch.delenv(ALLOWED_ORIGINS_ENV, raising=False)


@pytest.fixture
def make_client(tmp_path):
    def factory(fetch_settings=None, allowed_origins=None):
        app = create_app(
            db_path=tmp_path / "test.db",
            fetch_settings=fetch_settings,
            allowed_origins=allowed_origins,
        )
        return TestClient(app)

    return factory


@contextmanager
def http_server(response_fn):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            response_fn(self)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.handle_error = lambda request, client_address: None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def send_plain(handler, status=200, headers=()):
    handler.send_response(status)
    for name, value in headers:
        handler.send_header(name, value)
    handler.end_headers()
    handler.wfile.write(b"ok")


def redirect_server(location):
    def respond(handler):
        handler.send_response(302)
        handler.send_header("Location", location)
        handler.end_headers()

    return respond


def demo_settings(port, **kwargs):
    return FetchSettings(
        demo_addresses=frozenset({f"127.0.0.1:{port}"}), **kwargs
    )


def error_code(response, status):
    assert response.status_code == status
    body = response.json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message"}
    assert body["error"]["message"]
    return body["error"]["code"]


def closed_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# POST /analyze


def test_analyze_manual_scores_saves_and_returns_assessment(make_client):
    client = make_client()
    response = client.post(
        "/analyze",
        json={
            "source": "manual",
            "hostname": "example.com",
            "headers": [
                ["Strict-Transport-Security", "max-age=31536000; includeSubDomains"],
                ["X-Frame-Options", "DENY"],
                ["X-Content-Type-Options", "nosniff"],
                ["Referrer-Policy", "strict-origin-when-cross-origin"],
            ],
            "cookies": [
                {
                    "name": "session",
                    "secure": True,
                    "http_only": True,
                    "same_site": "Lax",
                },
                {
                    "name": "prefs",
                    "secure": True,
                    "http_only": False,
                    "same_site": None,
                },
            ],
        },
    )
    assert response.status_code == 200
    report = response.json()
    assert isinstance(report["id"], int)
    assert report["source"] == "manual"
    assert report["hostname"] == "example.com"
    assert report["score"] == 60
    assert report["class"] == "needs_review"
    assert report["redirects"] == []
    assert report["tls"] is None
    assert report["created_at"].endswith("Z")
    finding_ids = [finding["id"] for finding in report["findings"]]
    assert finding_ids == ["csp.missing", "permissions_policy.missing"]
    for finding in report["findings"]:
        assert set(finding["fix"]) == {"nginx", "apache", "express", "warning"}
        assert finding["fix"]["warning"]
    assert report["cookies"] == [
        {
            "name": "session",
            "secure": True,
            "http_only": True,
            "same_site": "Lax",
            "findings": [],
        },
        {
            "name": "prefs",
            "secure": True,
            "http_only": False,
            "same_site": None,
            "findings": ["missing_http_only", "missing_same_site"],
        },
    ]

    saved = client.get(f"/assessments/{report['id']}")
    assert saved.status_code == 200
    assert saved.json() == report


def test_analyze_uses_canonical_header_names_and_allows_null_hostname(make_client):
    client = make_client()
    response = client.post(
        "/analyze",
        json={
            "headers": [
                ["strict-transport-security", "max-age=31536000"],
                ["x-frame-options", "DENY"],
                ["x-content-type-options", "nosniff"],
                ["referrer-policy", "strict-origin-when-cross-origin"],
                ["permissions-policy", "geolocation=(), camera=()"],
                [
                    "content-security-policy",
                    "default-src 'self'; object-src 'none'; base-uri 'self'",
                ],
            ],
        },
    )
    assert response.status_code == 200
    report = response.json()
    assert report["source"] == "manual"
    assert report["hostname"] is None
    assert report["score"] == 100
    assert report["class"] == "good"
    assert report["findings"] == []


def test_extension_analyze_is_not_saved(make_client):
    client = make_client()
    response = client.post(
        "/analyze",
        json={
            "source": "extension",
            "hostname": "example.com",
            "headers": [
                [
                    "content-security-policy",
                    "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
                ],
                ["strict-transport-security", "max-age=31536000; includeSubDomains"],
                ["x-frame-options", "DENY"],
                ["x-content-type-options", "nosniff"],
                ["referrer-policy", "strict-origin-when-cross-origin"],
                ["permissions-policy", "geolocation=(), camera=(), microphone=()"],
            ],
            "cookies": [
                {
                    "name": "session",
                    "secure": True,
                    "http_only": False,
                    "same_site": None,
                }
            ],
        },
    )
    assert response.status_code == 200
    report = response.json()
    assert report["id"] is None
    assert report["source"] == "extension"
    assert report["score"] == 100
    assert report["class"] == "good"
    assert report["findings"] == []
    assert report["redirects"] == []
    assert report["tls"] is None
    assert report["cookies"][0]["findings"] == [
        "missing_http_only",
        "missing_same_site",
    ]
    assert "value" not in report["cookies"][0]
    assert SECRET not in response.text

    stats = client.get("/stats").json()
    assert stats["assessments"]["total"] == 0
    missing = client.get("/assessments/1")
    assert error_code(missing, 404) == "not_found"


@pytest.mark.parametrize(
    "payload",
    [
        {"source": "scan", "headers": []},
        {"source": "manual"},
        {"source": "manual", "headers": [["X-Frame-Options"]]},
        {"source": "manual", "headers": [], "extra": True},
        {"source": "manual", "headers": [], "hostname": "https://example.com/"},
        {"source": "manual", "headers": [], "hostname": "example.com:443"},
        {"source": "manual", "headers": [], "hostname": "example.com/path"},
        {"source": "manual", "headers": [], "hostname": ""},
        {
            "source": "manual",
            "headers": [],
            "cookies": [
                {
                    "name": "session",
                    "secure": True,
                    "http_only": True,
                    "same_site": "Lax",
                    "value": SECRET,
                }
            ],
        },
    ],
)
def test_analyze_validation_errors(make_client, payload):
    client = make_client()
    response = client.post("/analyze", json=payload)
    assert error_code(response, 422) == "validation_error"
    assert SECRET not in response.text
    assert client.get("/stats").json()["assessments"]["total"] == 0


# POST /scan


def test_scan_fetches_scores_saves_and_strips_cookie_values(make_client):
    headers = [
        ("Content-Security-Policy", "script-src * 'unsafe-inline'; object-src *"),
        ("Strict-Transport-Security", "max-age=0"),
        ("X-Frame-Options", "ALLOW-FROM https://example.com"),
        ("Referrer-Policy", "unsafe-url"),
        (
            "Set-Cookie",
            f"session={SECRET}; Path=/; Secure; HttpOnly; SameSite=Lax",
        ),
    ]

    with http_server(lambda handler: send_plain(handler, headers=headers)) as port:
        client = make_client(fetch_settings=demo_settings(port))
        response = client.post(
            "/scan",
            json={"url": f"http://127.0.0.1:{port}/hidden?token=abc"},
        )

    assert response.status_code == 200
    report = response.json()
    assert isinstance(report["id"], int)
    assert report["source"] == "scan"
    assert report["hostname"] == "127.0.0.1"
    assert report["score"] == 0
    assert report["class"] == "weak"
    assert report["tls"] is None
    assert report["redirects"] == [
        {
            "hop": 1,
            "scheme": "http",
            "host": "127.0.0.1",
            "port": port,
            "status": 200,
            "location_scheme": None,
            "location_host": None,
        }
    ]
    assert report["cookies"] == [
        {
            "name": "session",
            "secure": True,
            "http_only": True,
            "same_site": "Lax",
            "findings": [],
        }
    ]
    ids = [finding["id"] for finding in report["findings"]]
    assert ids == [
        "csp.unsafe_script_sources",
        "hsts.zero_max_age",
        "framing.invalid",
        "xcto.missing",
        "referrer_policy.unsafe_url",
        "permissions_policy.missing",
    ]
    for finding in report["findings"]:
        assert set(finding["fix"]) == {"nginx", "apache", "express", "warning"}
    text = response.text
    assert SECRET not in text
    assert "token=abc" not in text
    assert "/hidden" not in text

    saved = client.get(f"/assessments/{report['id']}")
    assert saved.status_code == 200
    assert saved.json() == report


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8080/",
        "http://127.0.0.1:8081/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
    ],
)
def test_scan_blocked_addresses_return_403(make_client, url):
    client = make_client()
    response = client.post("/scan", json={"url": url})
    assert error_code(response, 403) == "blocked_address"
    assert client.get("/stats").json()["assessments"]["total"] == 0


def test_scan_redirect_to_private_address_returns_403(make_client):
    with http_server(redirect_server("http://10.0.0.1/")) as port:
        client = make_client(fetch_settings=demo_settings(port))
        response = client.post("/scan", json={"url": f"http://127.0.0.1:{port}/"})
    assert error_code(response, 403) == "blocked_address"
    assert client.get("/stats").json()["assessments"]["total"] == 0


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "http://user:pass@example.com/",
        "http://",
    ],
)
def test_scan_invalid_url_returns_400(make_client, url):
    client = make_client()
    response = client.post("/scan", json={"url": url})
    assert error_code(response, 400) == "invalid_url"
    assert client.get("/stats").json()["assessments"]["total"] == 0


def test_scan_missing_url_returns_422(make_client):
    client = make_client()
    response = client.post("/scan", json={})
    assert error_code(response, 422) == "validation_error"


def test_scan_too_many_redirects_returns_409(make_client):
    with http_server(redirect_server("/again")) as port:
        client = make_client(fetch_settings=demo_settings(port))
        response = client.post("/scan", json={"url": f"http://127.0.0.1:{port}/"})
    assert error_code(response, 409) == "too_many_redirects"
    assert client.get("/stats").json()["assessments"]["total"] == 0


def test_scan_fetch_failed_returns_502(make_client):
    port = closed_port()
    client = make_client(fetch_settings=demo_settings(port))
    response = client.post("/scan", json={"url": f"http://127.0.0.1:{port}/"})
    assert error_code(response, 502) == "fetch_failed"
    assert client.get("/stats").json()["assessments"]["total"] == 0


def test_scan_bad_status_returns_502_and_is_not_saved(make_client):
    with http_server(lambda handler: send_plain(handler, status=404)) as port:
        client = make_client(fetch_settings=demo_settings(port))
        response = client.post("/scan", json={"url": f"http://127.0.0.1:{port}/"})
    assert error_code(response, 502) == "bad_status"
    assert client.get("/stats").json()["assessments"]["total"] == 0


def test_scan_timeout_returns_504(make_client):
    def respond(handler):
        time.sleep(0.6)
        send_plain(handler)

    with http_server(respond) as port:
        client = make_client(fetch_settings=demo_settings(port, timeout=0.2))
        response = client.post("/scan", json={"url": f"http://127.0.0.1:{port}/"})
    assert error_code(response, 504) == "timeout"
    assert client.get("/stats").json()["assessments"]["total"] == 0


tls_only = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="openssl is needed to make test certs"
)


@contextmanager
def https_server(cert, key, response_fn):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            response_fn(self)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.handle_error = lambda request, client_address: None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@tls_only
def test_scan_tls_error_returns_502_and_is_not_saved(make_client, tmp_path):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    with https_server(cert, key, lambda handler: send_plain(handler)) as port:
        client = make_client(fetch_settings=demo_settings(port))
        response = client.post("/scan", json={"url": f"https://127.0.0.1:{port}/"})
    assert error_code(response, 502) == "tls_error"
    assert client.get("/stats").json()["assessments"]["total"] == 0


# GET /assessments/{id}


def test_get_assessment_not_found_returns_404(make_client):
    client = make_client()
    response = client.get("/assessments/999")
    assert error_code(response, 404) == "not_found"
    assert response.json()["error"]["message"] == "Assessment 999 not found."


def test_get_assessment_with_bad_id_returns_422(make_client):
    client = make_client()
    response = client.get("/assessments/abc")
    assert error_code(response, 422) == "validation_error"


# GET /stats


def test_stats_returns_real_empty_results(make_client):
    client = make_client()
    stats = client.get("/stats")
    assert stats.status_code == 200
    assert stats.json() == {
        "assessments": {
            "total": 0,
            "by_source": {"scan": 0, "manual": 0},
            "by_class": {"good": 0, "needs_review": 0, "weak": 0},
            "average_score": None,
        },
        "header_presence": {
            "Content-Security-Policy": 0.0,
            "Strict-Transport-Security": 0.0,
            "X-Frame-Options": 0.0,
            "X-Content-Type-Options": 0.0,
            "Referrer-Policy": 0.0,
            "Permissions-Policy": 0.0,
        },
        "study": {"total_sites": 0, "scanned": 0, "failed": 0, "by_group": {}},
        "dataset": {
            "dirfast": {"rows": 0},
            "coresec": {"rows": 0},
            "unique_domains": 0,
        },
    }


def test_stats_counts_saved_reports_only(make_client):
    with http_server(
        lambda handler: send_plain(
            handler,
            headers=[
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
            ],
        )
    ) as port:
        client = make_client(fetch_settings=demo_settings(port))
        manual = client.post(
            "/analyze",
            json={
                "hostname": "example.com",
                "headers": [
                    ["Strict-Transport-Security", "max-age=31536000; includeSubDomains"],
                    ["X-Frame-Options", "DENY"],
                    ["X-Content-Type-Options", "nosniff"],
                    ["Referrer-Policy", "strict-origin-when-cross-origin"],
                ],
            },
        ).json()
        scanned = client.post(
            "/scan", json={"url": f"http://127.0.0.1:{port}/"}
        ).json()
        client.post(
            "/analyze",
            json={"source": "extension", "hostname": "example.com", "headers": []},
        )

    stats = client.get("/stats").json()
    assert stats["assessments"]["total"] == 2
    assert stats["assessments"]["by_source"] == {"scan": 1, "manual": 1}
    assert sum(stats["assessments"]["by_class"].values()) == 2
    assert stats["assessments"]["by_class"][manual["class"]] >= 1
    assert stats["assessments"]["by_class"][scanned["class"]] >= 1
    assert stats["assessments"]["average_score"] == round(
        (manual["score"] + scanned["score"]) / 2, 1
    )
    # header_presence counts saved mini study scans only.
    assert stats["header_presence"]["Content-Security-Policy"] == 0.0


# GET /dataset


def test_dataset_returns_real_empty_results_and_echoes_paging(make_client):
    client = make_client()
    for url, limit, offset in [
        ("/dataset", 50, 0),
        ("/dataset?source=dirfast&class=good&limit=10&offset=5", 10, 5),
    ]:
        response = client.get(url)
        assert response.status_code == 200
        assert response.json() == {
            "total": 0,
            "limit": limit,
            "offset": offset,
            "items": [],
        }


@pytest.mark.parametrize(
    "url,message",
    [
        ("/dataset?limit=0", "limit must be between 1 and 200."),
        ("/dataset?limit=201", "limit must be between 1 and 200."),
        ("/dataset?limit=abc", "limit must be between 1 and 200."),
        ("/dataset?offset=-1", "offset must be 0 or more."),
        ("/dataset?offset=abc", "offset must be 0 or more."),
        ("/dataset?source=other", "source must be dirfast or coresec."),
        ("/dataset?class=other", "class must be good, needs_review or weak."),
    ],
)
def test_dataset_validation_errors(make_client, url, message):
    client = make_client()
    response = client.get(url)
    assert error_code(response, 422) == "validation_error"
    assert response.json()["error"]["message"] == message


# CORS


def test_cors_allows_only_web_app_origin(make_client):
    client = make_client()
    allowed = client.options(
        "/analyze",
        headers={
            "Origin": DEFAULT_WEB_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == DEFAULT_WEB_ORIGIN

    simple = client.get("/stats", headers={"Origin": DEFAULT_WEB_ORIGIN})
    assert simple.headers["access-control-allow-origin"] == DEFAULT_WEB_ORIGIN

    blocked = client.get("/stats", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in blocked.headers

    preflight = client.options(
        "/analyze",
        headers={
            "Origin": "http://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert preflight.headers.get("access-control-allow-origin") != "*"
    assert "access-control-allow-origin" not in preflight.headers


def test_allowed_origins_from_env_never_returns_wildcard(monkeypatch):
    assert allowed_origins_from_env() == [DEFAULT_WEB_ORIGIN, EXTENSION_ORIGIN]

    monkeypatch.setenv(ALLOWED_ORIGINS_ENV, "*")
    assert allowed_origins_from_env() == [DEFAULT_WEB_ORIGIN, EXTENSION_ORIGIN]

    monkeypatch.setenv(
        ALLOWED_ORIGINS_ENV,
        f"*, chrome-extension://abcdefghijklmnop, {DEFAULT_WEB_ORIGIN}",
    )
    origins = allowed_origins_from_env()
    assert "*" not in origins
    assert "chrome-extension://abcdefghijklmnop" in origins
    assert DEFAULT_WEB_ORIGIN in origins


def test_cors_allows_only_the_pinned_extension_origin_by_default(make_client):
    client = make_client()
    allowed = client.get("/stats", headers={"Origin": EXTENSION_ORIGIN})
    assert allowed.headers["access-control-allow-origin"] == EXTENSION_ORIGIN

    preflight = client.options(
        "/analyze",
        headers={
            "Origin": EXTENSION_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert preflight.headers["access-control-allow-origin"] == EXTENSION_ORIGIN

    other_extension = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    blocked = client.get("/stats", headers={"Origin": other_extension})
    assert "access-control-allow-origin" not in blocked.headers


def test_cors_allows_extension_origin_when_configured(make_client, monkeypatch):
    extension_origin = "chrome-extension://abcdefghijklmnop"
    monkeypatch.setenv(
        ALLOWED_ORIGINS_ENV, f"{DEFAULT_WEB_ORIGIN},{extension_origin}"
    )
    client = make_client()
    response = client.get("/stats", headers={"Origin": extension_origin})
    assert response.headers["access-control-allow-origin"] == extension_origin
    blocked = client.get("/stats", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in blocked.headers


def test_cors_rejects_explicit_wildcard(make_client):
    with pytest.raises(ValueError):
        make_client(allowed_origins=["*"])
