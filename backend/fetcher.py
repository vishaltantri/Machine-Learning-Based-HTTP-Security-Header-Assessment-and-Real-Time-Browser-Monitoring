"""Safe HTTP and HTTPS fetcher with SSRF protection.

The fetcher resolves a hostname, checks every address, connects to the
checked address, and verifies TLS against the hostname. Redirects are
checked on every hop. A development setting can allow one exact demo
address. That setting is off by default.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPException, HTTPResponse
from urllib.parse import quote, urljoin, urlsplit

from core.cookies import assess_cookies

DEMO_ADDRESS_ENV = "HEADERGUARD_DEMO_ADDRESS"
FETCHER_VERSION = "0.2"
USER_AGENT = f"HeaderGuard/{FETCHER_VERSION}"
DEFAULT_TIMEOUT = 10.0
MAX_REDIRECTS = 5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class FetchError(Exception):
    """Fetch failure with an error code from docs/api.md."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class _NoAnswer(Exception):
    """The target did not answer. Used for the port 80 to 443 fallback."""

    def __init__(self, timed_out: bool = False):
        super().__init__("no answer")
        self.timed_out = timed_out


@dataclass(frozen=True)
class _Response:
    status: int
    headers: list[tuple[str, str]]
    tls: dict | None


def _parse_demo_address(value: str | None) -> tuple[str, int] | None:
    if not value:
        return None
    host, sep, port_text = value.strip().rpartition(":")
    host = host.strip().strip("[]").lower()
    port_text = port_text.strip()
    if not sep or not host or not port_text.isdigit():
        return None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    return host, port


def demo_addresses_from_env() -> frozenset[str]:
    """Read HEADERGUARD_DEMO_ADDRESS as a comma-separated list.

    Return an empty set when unset.
    """
    raw = os.environ.get(DEMO_ADDRESS_ENV)
    if not raw:
        return frozenset()
    addresses = set()
    for item in raw.split(","):
        parsed = _parse_demo_address(item)
        if parsed is not None:
            addresses.add(f"{parsed[0]}:{parsed[1]}")
    return frozenset(addresses)


@dataclass(frozen=True)
class FetchSettings:
    """Fetcher settings. The demo addresses are off by default."""

    demo_addresses: frozenset[str] = frozenset()
    timeout: float = DEFAULT_TIMEOUT
    max_redirects: int = MAX_REDIRECTS
    ssl_context: ssl.SSLContext | None = None

    @classmethod
    def from_env(cls) -> "FetchSettings":
        return cls(demo_addresses=demo_addresses_from_env())


def settings_from_env() -> FetchSettings:
    """Build settings from environment variables."""
    return FetchSettings.from_env()


def _is_demo_target(host: str, port: int, settings: FetchSettings) -> bool:
    if not settings.demo_addresses:
        return False
    return f"{host.lower()}:{port}" in settings.demo_addresses


def is_public_address(ip_text: str) -> bool:
    """Return True only for a public IP address."""
    try:
        address = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return (
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


def _resolve(host: str, port: int) -> list[tuple[int, str]]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise FetchError("fetch_failed", "DNS lookup failed.") from exc
    addresses = []
    seen = set()
    for family, _socktype, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if ip in seen:
            continue
        seen.add(ip)
        addresses.append((family, ip))
    if not addresses:
        raise FetchError("fetch_failed", "DNS lookup returned no address.")
    return addresses


def _check_addresses(
    host: str, port: int, settings: FetchSettings
) -> list[tuple[int, str]]:
    addresses = _resolve(host, port)
    if _is_demo_target(host, port, settings):
        return addresses
    for _family, ip in addresses:
        if not is_public_address(ip):
            raise FetchError(
                "blocked_address", "The address is not a public address."
            )
    return addresses


def _normalise_host(host: str | None) -> str | None:
    if host is None:
        return None
    host = host.strip().rstrip(".").lower()
    if not host:
        return None
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def _format_host(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def _authority(host: str, port: int, scheme: str, include_default: bool = False) -> str:
    default_port = 443 if scheme == "https" else 80
    host_part = _format_host(host)
    if include_default or port != default_port:
        return f"{host_part}:{port}"
    return host_part


def _request_target(parts) -> str:
    """Build a request path and query. Keep it in memory only."""
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    target = quote(path, safe="/%:@!$&'()*+,;=-._~")
    if parts.query:
        target += "?" + quote(
            parts.query, safe="=&%/:?@!$'()*+,;.-_~"
        )
    if any(character in target for character in "\r\n\t "):
        raise FetchError("invalid_url", "The URL path is not valid.")
    return target


def _initial_target(
    url: str, settings: FetchSettings
) -> tuple[str, str, int, str]:
    if not isinstance(url, str) or not url.strip():
        raise FetchError("invalid_url", "The URL is empty.")
    text = url.strip()
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise FetchError("invalid_url", "The URL is not valid.") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise FetchError("invalid_url", "Only HTTP and HTTPS are allowed.")
    if parts.username is not None or parts.password is not None:
        raise FetchError(
            "invalid_url", "The URL must not contain a user name or password."
        )
    host = _normalise_host(parts.hostname)
    if host is None:
        raise FetchError("invalid_url", "The URL has no host.")
    try:
        explicit_port = parts.port
    except ValueError as exc:
        raise FetchError("invalid_url", "The URL port is not valid.") from exc
    target = _request_target(parts)
    default_port = 443 if scheme == "https" else 80
    effective_port = explicit_port if explicit_port is not None else default_port
    if _is_demo_target(host, effective_port, settings):
        return scheme, host, effective_port, target
    # Other targets always start at http:// on port 80.
    return "http", host, 80, target


def _redirect_target(
    location: str,
    scheme: str,
    host: str,
    port: int,
    target: str,
    settings: FetchSettings,
) -> tuple[str, str, int, str]:
    base = (
        f"{scheme}://{_authority(host, port, scheme, include_default=True)}"
        f"{target}"
    )
    try:
        parts = urlsplit(urljoin(base, location.strip()))
    except ValueError as exc:
        raise FetchError("invalid_url", "The redirect target is not valid.") from exc
    next_scheme = parts.scheme.lower()
    if next_scheme not in ("http", "https"):
        raise FetchError("invalid_url", "Only HTTP and HTTPS redirects are allowed.")
    next_host = _normalise_host(parts.hostname)
    if next_host is None:
        raise FetchError("invalid_url", "The redirect has no host.")
    try:
        explicit_port = parts.port
    except ValueError as exc:
        raise FetchError("invalid_url", "The redirect port is not valid.") from exc
    next_target = _request_target(parts)
    default_port = 443 if next_scheme == "https" else 80
    effective_port = explicit_port if explicit_port is not None else default_port
    if _is_demo_target(next_host, effective_port, settings):
        return next_scheme, next_host, effective_port, next_target
    return next_scheme, next_host, default_port, next_target


def _cert_field(cert_part, keys: tuple[str, ...]) -> str:
    values: dict[str, str] = {}
    for rdn in cert_part or ():
        for key, value in rdn:
            values[key] = value
    for key in keys:
        if values.get(key):
            return values[key]
    return ""


def _cert_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(
            ssl.cert_time_to_seconds(value), tz=timezone.utc
        )
    except (ValueError, OverflowError):
        return None


def _format_datetime(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _tls_details(sock: ssl.SSLSocket) -> dict:
    cert = sock.getpeercert() or {}
    now = datetime.now(timezone.utc)
    valid_from = _cert_datetime(cert.get("notBefore"))
    valid_until = _cert_datetime(cert.get("notAfter"))
    days = (valid_until - now).days if valid_until is not None else 0
    return {
        "version": sock.version() or "",
        "issuer": _cert_field(cert.get("issuer"), ("commonName", "organizationName")),
        "subject": _cert_field(cert.get("subject"), ("commonName",)),
        "valid_from": _format_datetime(valid_from),
        "valid_until": _format_datetime(valid_until),
        "days_until_expiry": days,
    }


def _request_once(
    scheme: str,
    host: str,
    port: int,
    settings: FetchSettings,
    target: str = "/",
) -> _Response:
    addresses = _check_addresses(host, port, settings)
    timed_out = False
    for family, ip in addresses:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(settings.timeout)
        try:
            # Connect to the exact IP address that was checked.
            sock.connect((ip, port))
        except (socket.timeout, TimeoutError):
            sock.close()
            timed_out = True
            continue
        except OSError:
            sock.close()
            continue

        try:
            tls_info = None
            if scheme == "https":
                context = settings.ssl_context or ssl.create_default_context()
                try:
                    # Verify the certificate against the hostname, not the IP.
                    sock = context.wrap_socket(sock, server_hostname=host)
                except ssl.SSLCertVerificationError as exc:
                    raise FetchError(
                        "tls_error", "The certificate is invalid or expired."
                    ) from exc
                except ssl.SSLError as exc:
                    raise FetchError("tls_error", "TLS handshake failed.") from exc
                except (socket.timeout, TimeoutError) as exc:
                    raise _NoAnswer(timed_out=True) from exc
                tls_info = _tls_details(sock)

            request = (
                f"GET {target} HTTP/1.1\r\n"
                f"Host: {_authority(host, port, scheme)}\r\n"
                f"User-Agent: {USER_AGENT}\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            try:
                sock.sendall(request)
                response = HTTPResponse(sock, method="GET")
                response.begin()
                status = response.status
                raw_headers = response.getheaders()
                response.close()
            except (socket.timeout, TimeoutError) as exc:
                raise _NoAnswer(timed_out=True) from exc
            except HTTPException as exc:
                raise FetchError(
                    "fetch_failed", "The server sent an invalid response."
                ) from exc
            except OSError as exc:
                raise FetchError("fetch_failed", "The request failed.") from exc
            return _Response(status=status, headers=raw_headers, tls=tls_info)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    raise _NoAnswer(timed_out=timed_out)


def _no_answer_error(exc: _NoAnswer) -> FetchError:
    if exc.timed_out:
        return FetchError("timeout", "Fetch timed out.")
    return FetchError("fetch_failed", "The target did not answer.")


def _follow(
    scheme: str,
    host: str,
    port: int,
    target: str,
    response: _Response,
    settings: FetchSettings,
) -> dict:
    redirects = []
    while True:
        raw_headers = response.headers
        location = None
        for name, value in raw_headers:
            if name.lower() == "location":
                location = value
                break

        if response.status in REDIRECT_STATUSES and location:
            if len(redirects) >= settings.max_redirects:
                raise FetchError("too_many_redirects", "More than 5 redirects.")
            next_scheme, next_host, next_port, next_target = _redirect_target(
                location, scheme, host, port, target, settings
            )
            redirects.append(
                {
                    "hop": len(redirects) + 1,
                    "scheme": scheme,
                    "host": host,
                    "port": port,
                    "status": response.status,
                    "location_scheme": next_scheme,
                    "location_host": next_host,
                }
            )
            scheme, host, port = next_scheme, next_host, next_port
            target = next_target
            try:
                response = _request_once(
                    scheme, host, port, settings, target
                )
            except _NoAnswer as exc:
                raise _no_answer_error(exc) from None
            continue

        final_headers = []
        set_cookie_values = []
        for name, value in raw_headers:
            if name.lower() == "set-cookie":
                set_cookie_values.append(value)
            else:
                final_headers.append((name, value))

        redirects.append(
            {
                "hop": len(redirects) + 1,
                "scheme": scheme,
                "host": host,
                "port": port,
                "status": response.status,
                "location_scheme": None,
                "location_host": None,
            }
        )
        if not 200 <= response.status < 300:
            raise FetchError(
                "bad_status", f"The final response status is {response.status}."
            )
        return {
            "hostname": host,
            "headers": final_headers,
            "cookies": assess_cookies(set_cookie_values),
            "redirects": redirects,
            "tls": response.tls,
        }


def fetch(url: str, settings: FetchSettings | None = None) -> dict:
    """Fetch a URL safely and return headers, cookies, redirects and TLS."""
    settings = settings or FetchSettings.from_env()
    scheme, host, port, target = _initial_target(url, settings)

    if _is_demo_target(host, port, settings):
        try:
            response = _request_once(scheme, host, port, settings, target)
        except _NoAnswer as exc:
            raise _no_answer_error(exc) from None
        return _follow(scheme, host, port, target, response, settings)

    try:
        response = _request_once("http", host, 80, settings, target)
        first = ("http", host, 80, target, response)
    except _NoAnswer as first_failure:
        try:
            response = _request_once("https", host, 443, settings, target)
            first = ("https", host, 443, target, response)
        except _NoAnswer as second_failure:
            timed_out = first_failure.timed_out or second_failure.timed_out
            raise _no_answer_error(_NoAnswer(timed_out=timed_out)) from None
    return _follow(*first, settings)
