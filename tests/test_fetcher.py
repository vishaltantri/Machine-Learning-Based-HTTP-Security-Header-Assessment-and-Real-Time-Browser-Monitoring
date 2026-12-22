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

import backend.fetcher as fetcher
from backend.fetcher import (
    DEMO_ADDRESS_ENV,
    FetchError,
    FetchSettings,
    fetch,
    is_public_address,
    settings_from_env,
)

SECRET = "SUPER_SECRET_COOKIE_VALUE_98765"


@pytest.fixture(autouse=True)
def clear_demo_env(monkeypatch):
    monkeypatch.delenv(DEMO_ADDRESS_ENV, raising=False)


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


# Address checks

PUBLIC_ADDRESSES = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "::ffff:8.8.8.8"]

BLOCKED_ADDRESSES = [
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "127.0.0.1",
    "169.254.169.254",
    "0.0.0.0",
    "::1",
    "fe80::1",
    "fc00::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
]


@pytest.mark.parametrize("address", PUBLIC_ADDRESSES)
def test_public_addresses_are_allowed(address):
    assert is_public_address(address)


@pytest.mark.parametrize("address", BLOCKED_ADDRESSES)
def test_private_and_local_addresses_are_not_public(address):
    assert not is_public_address(address)


@pytest.mark.parametrize("address", BLOCKED_ADDRESSES)
def test_literal_blocked_addresses_are_refused(address):
    host = f"[{address}]" if ":" in address else address
    with pytest.raises(FetchError) as excinfo:
        fetch(f"http://{host}/")
    assert excinfo.value.code == "blocked_address"


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
    ],
)
def test_names_resolving_to_blocked_addresses_are_refused(monkeypatch, address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(fetcher, "_resolve", lambda host, port: [(family, address)])
    with pytest.raises(FetchError) as excinfo:
        fetch("http://internal.example/")
    assert excinfo.value.code == "blocked_address"


def test_mixed_public_and_private_resolution_is_refused(monkeypatch):
    monkeypatch.setattr(
        fetcher,
        "_resolve",
        lambda host, port: [
            (socket.AF_INET, "93.184.216.34"),
            (socket.AF_INET, "10.0.0.1"),
        ],
    )
    with pytest.raises(FetchError) as excinfo:
        fetch("http://mixed.example/")
    assert excinfo.value.code == "blocked_address"


# Demo address setting

def test_demo_setting_is_off_by_default():
    assert settings_from_env().demo_addresses == frozenset()


def test_demo_setting_reads_env_and_ignores_bad_values(monkeypatch):
    monkeypatch.setenv(DEMO_ADDRESS_ENV, "127.0.0.1:8080")
    assert settings_from_env().demo_addresses == frozenset({"127.0.0.1:8080"})
    for bad in ["", "localhost", "127.0.0.1:abc", "127.0.0.1:70000"]:
        monkeypatch.setenv(DEMO_ADDRESS_ENV, bad)
        assert settings_from_env().demo_addresses == frozenset()


def test_demo_setting_accepts_both_demo_addresses_and_nothing_else(monkeypatch):
    monkeypatch.setenv(DEMO_ADDRESS_ENV, "127.0.0.1:8080, 127.0.0.1:8081")
    settings = settings_from_env()
    assert settings.demo_addresses == frozenset(
        {"127.0.0.1:8080", "127.0.0.1:8081"}
    )
    assert fetcher._is_demo_target("127.0.0.1", 8080, settings)
    assert fetcher._is_demo_target("127.0.0.1", 8081, settings)
    assert not fetcher._is_demo_target("127.0.0.1", 8082, settings)
    assert not fetcher._is_demo_target("127.0.0.1", 80, settings)
    assert not fetcher._is_demo_target("localhost", 8080, settings)
    assert not fetcher._is_demo_target("10.0.0.1", 8080, settings)


def test_demo_address_is_blocked_when_setting_is_off():
    with http_server(lambda handler: send_plain(handler)) as port:
        with pytest.raises(FetchError) as excinfo:
            fetch(f"http://127.0.0.1:{port}/")
        assert excinfo.value.code == "blocked_address"


def test_only_exact_demo_address_is_allowed():
    with http_server(lambda handler: send_plain(handler)) as allowed_port:
        with http_server(lambda handler: send_plain(handler)) as other_port:
            settings = FetchSettings(
                demo_addresses=frozenset({f"127.0.0.1:{allowed_port}"})
            )
            result = fetch(f"http://127.0.0.1:{allowed_port}/", settings)
            assert result["redirects"][0]["status"] == 200

            with pytest.raises(FetchError) as excinfo:
                fetch(f"http://127.0.0.1:{other_port}/", settings)
            assert excinfo.value.code == "blocked_address"

            with pytest.raises(FetchError) as host_error:
                fetch(f"http://localhost:{allowed_port}/", settings)
            assert host_error.value.code == "blocked_address"


# Redirects to blocked targets

def redirect_server(location):
    def respond(handler):
        handler.send_response(302)
        handler.send_header("Location", location)
        handler.end_headers()

    return respond


def test_redirect_to_private_address_is_refused():
    with http_server(redirect_server("http://10.0.0.1/")) as port:
        settings = FetchSettings(demo_addresses=frozenset({f"127.0.0.1:{port}"}))
        with pytest.raises(FetchError) as excinfo:
            fetch(f"http://127.0.0.1:{port}/", settings)
        assert excinfo.value.code == "blocked_address"


def test_redirect_to_loopback_ipv6_is_refused():
    with http_server(redirect_server("http://[::1]/")) as port:
        settings = FetchSettings(demo_addresses=frozenset({f"127.0.0.1:{port}"}))
        with pytest.raises(FetchError) as excinfo:
            fetch(f"http://127.0.0.1:{port}/", settings)
        assert excinfo.value.code == "blocked_address"


def test_redirect_to_ipv4_mapped_address_is_refused():
    with http_server(redirect_server("http://[::ffff:127.0.0.1]/")) as port:
        settings = FetchSettings(demo_addresses=frozenset({f"127.0.0.1:{port}"}))
        with pytest.raises(FetchError) as excinfo:
            fetch(f"http://127.0.0.1:{port}/", settings)
        assert excinfo.value.code == "blocked_address"


def test_redirect_to_other_loopback_port_is_refused():
    with http_server(lambda handler: send_plain(handler)) as other_port:
        location = f"http://127.0.0.1:{other_port}/"
        with http_server(redirect_server(location)) as port:
            settings = FetchSettings(demo_addresses=frozenset({f"127.0.0.1:{port}"}))
            with pytest.raises(FetchError) as excinfo:
                fetch(f"http://127.0.0.1:{port}/", settings)
            assert excinfo.value.code == "blocked_address"


def test_redirect_to_name_resolving_to_private_address_is_refused(monkeypatch):
    def fake_resolve(host, port):
        if host == "evil.example":
            return [(socket.AF_INET, "169.254.169.254")]
        return [(socket.AF_INET, "127.0.0.1")]

    monkeypatch.setattr(fetcher, "_resolve", fake_resolve)
    with http_server(redirect_server("http://evil.example/")) as port:
        settings = FetchSettings(demo_addresses=frozenset({f"127.0.0.1:{port}"}))
        with pytest.raises(FetchError) as excinfo:
            fetch(f"http://127.0.0.1:{port}/", settings)
        assert excinfo.value.code == "blocked_address"


# Normal fetching

def test_fetch_follows_redirects_records_hops_and_drops_cookie_values():
    calls = {"count": 0}

    def respond(handler):
        calls["count"] += 1
        if calls["count"] == 1:
            handler.send_response(301)
            handler.send_header("Location", "/next")
            handler.end_headers()
        else:
            send_plain(
                handler,
                status=200,
                headers=[
                    ("X-Frame-Options", "DENY"),
                    (
                        "Set-Cookie",
                        f"session={SECRET}; Path=/; Secure; HttpOnly; SameSite=Lax",
                    ),
                ],
            )

    with http_server(respond) as port:
        settings = FetchSettings(demo_addresses=frozenset({f"127.0.0.1:{port}"}))
        result = fetch(f"http://127.0.0.1:{port}/hidden?token=abc", settings)

    assert result["hostname"] == "127.0.0.1"
    assert result["redirects"] == [
        {
            "hop": 1,
            "scheme": "http",
            "host": "127.0.0.1",
            "port": port,
            "status": 301,
            "location_scheme": "http",
            "location_host": "127.0.0.1",
        },
        {
            "hop": 2,
            "scheme": "http",
            "host": "127.0.0.1",
            "port": port,
            "status": 200,
            "location_scheme": None,
            "location_host": None,
        },
    ]
    assert ("X-Frame-Options", "DENY") in result["headers"]
    assert result["cookies"] == [
        {
            "name": "session",
            "secure": True,
            "http_only": True,
            "same_site": "Lax",
            "findings": [],
        }
    ]
    assert result["tls"] is None
    text = json.dumps(result)
    assert SECRET not in text
    assert "/hidden" not in text


def test_redirect_to_path_works_and_no_path_is_recorded():
    seen = []

    def respond(handler):
        seen.append(handler.path)
        if handler.path == "/to/en":
            handler.send_response(302)
            handler.send_header("Location", "/en?lang=hi")
            handler.end_headers()
        elif handler.path == "/en?lang=hi":
            send_plain(
                handler,
                status=200,
                headers=[
                    ("X-Frame-Options", "DENY"),
                    (
                        "Set-Cookie",
                        f"session={SECRET}; Path=/; Secure; HttpOnly; SameSite=Lax",
                    ),
                ],
            )
        else:
            send_plain(handler, status=404)

    with http_server(respond) as port:
        settings = FetchSettings(
            demo_addresses=frozenset({f"127.0.0.1:{port}"})
        )
        result = fetch(f"http://127.0.0.1:{port}/to/en", settings)

    assert seen == ["/to/en", "/en?lang=hi"]
    assert [hop["status"] for hop in result["redirects"]] == [302, 200]
    for hop in result["redirects"]:
        assert set(hop) == {
            "hop",
            "scheme",
            "host",
            "port",
            "status",
            "location_scheme",
            "location_host",
        }
    text = json.dumps(result)
    assert "/to/en" not in text
    assert "/en" not in text
    assert "lang=hi" not in text
    assert SECRET not in text


def test_relative_redirect_location_uses_current_path():
    seen = []

    def respond(handler):
        seen.append(handler.path)
        if handler.path == "/":
            handler.send_response(302)
            handler.send_header("Location", "home")
            handler.end_headers()
        elif handler.path == "/home":
            send_plain(handler, status=200)
        else:
            send_plain(handler, status=404)

    with http_server(respond) as port:
        settings = FetchSettings(
            demo_addresses=frozenset({f"127.0.0.1:{port}"})
        )
        result = fetch(f"http://127.0.0.1:{port}/", settings)

    assert seen == ["/", "/home"]
    assert result["redirects"][1]["status"] == 200
    text = json.dumps(result)
    assert "/home" not in text


def test_redirect_path_loop_still_fails():
    seen = []

    def respond(handler):
        seen.append(handler.path)
        handler.send_response(302)
        handler.send_header(
            "Location", "/b" if handler.path == "/a" else "/a"
        )
        handler.end_headers()

    with http_server(respond) as port:
        settings = FetchSettings(
            demo_addresses=frozenset({f"127.0.0.1:{port}"})
        )
        with pytest.raises(FetchError) as excinfo:
            fetch(f"http://127.0.0.1:{port}/a", settings)

    assert excinfo.value.code == "too_many_redirects"
    assert set(seen) == {"/a", "/b"}
    assert len(seen) == 6


def test_too_many_redirects_is_refused():
    with http_server(redirect_server("/again")) as port:
        settings = FetchSettings(demo_addresses=frozenset({f"127.0.0.1:{port}"}))
        with pytest.raises(FetchError) as excinfo:
            fetch(f"http://127.0.0.1:{port}/", settings)
        assert excinfo.value.code == "too_many_redirects"


def test_non_2xx_final_status_is_bad_status():
    with http_server(lambda handler: send_plain(handler, status=404)) as port:
        settings = FetchSettings(demo_addresses=frozenset({f"127.0.0.1:{port}"}))
        with pytest.raises(FetchError) as excinfo:
            fetch(f"http://127.0.0.1:{port}/", settings)
        assert excinfo.value.code == "bad_status"


def test_slow_server_raises_timeout():
    def respond(handler):
        time.sleep(0.6)
        send_plain(handler)

    with http_server(respond) as port:
        settings = FetchSettings(
            demo_addresses=frozenset({f"127.0.0.1:{port}"}), timeout=0.2
        )
        with pytest.raises(FetchError) as excinfo:
            fetch(f"http://127.0.0.1:{port}/", settings)
        assert excinfo.value.code == "timeout"


# TLS: connect to the checked IP, verify against the hostname

pytestmark_tls = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="openssl is needed to make test certs"
)


@pytest.fixture
def tls_cert(tmp_path):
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
    return cert, key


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


@pytestmark_tls
def test_https_connects_to_checked_ip_and_verifies_hostname(tls_cert, monkeypatch):
    cert, key = tls_cert
    monkeypatch.setattr(
        fetcher, "_resolve", lambda host, port: [(socket.AF_INET, "127.0.0.1")]
    )
    with https_server(cert, key, lambda handler: send_plain(handler)) as port:
        settings = FetchSettings(
            demo_addresses=frozenset({f"localhost:{port}"}),
            ssl_context=ssl.create_default_context(cafile=str(cert)),
        )
        result = fetch(f"https://localhost:{port}/", settings)

    assert result["redirects"][0]["scheme"] == "https"
    assert result["redirects"][0]["port"] == port
    tls_info = result["tls"]
    assert tls_info is not None
    assert tls_info["version"].startswith("TLS")
    assert tls_info["subject"] == "localhost"
    assert tls_info["issuer"] == "localhost"
    assert tls_info["valid_from"].endswith("Z")
    assert tls_info["valid_until"].endswith("Z")
    assert tls_info["days_until_expiry"] >= 1


@pytestmark_tls
def test_https_rejects_certificate_for_another_hostname(tls_cert):
    cert, key = tls_cert
    with https_server(cert, key, lambda handler: send_plain(handler)) as port:
        settings = FetchSettings(
            demo_addresses=frozenset({f"127.0.0.1:{port}"}),
            ssl_context=ssl.create_default_context(cafile=str(cert)),
        )
        with pytest.raises(FetchError) as excinfo:
            fetch(f"https://127.0.0.1:{port}/", settings)
        assert excinfo.value.code == "tls_error"


@pytestmark_tls
def test_https_rejects_untrusted_certificate(tls_cert):
    cert, key = tls_cert
    with https_server(cert, key, lambda handler: send_plain(handler)) as port:
        settings = FetchSettings(demo_addresses=frozenset({f"127.0.0.1:{port}"}))
        with pytest.raises(FetchError) as excinfo:
            fetch(f"https://127.0.0.1:{port}/", settings)
        assert excinfo.value.code == "tls_error"
