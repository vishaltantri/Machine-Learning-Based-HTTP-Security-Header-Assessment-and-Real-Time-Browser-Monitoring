"""Parse cookie flags and report missing flags. Cookie values are discarded."""

from collections.abc import Mapping

MISSING_SECURE = "missing_secure"
MISSING_HTTP_ONLY = "missing_http_only"
MISSING_SAME_SITE = "missing_same_site"

_SAME_SITE_NAMES = {
    "strict": "Strict",
    "lax": "Lax",
    "none": "None",
}


def normalise_same_site(value) -> str | None:
    """Return the SameSite value, or None when it is absent or empty."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return _SAME_SITE_NAMES.get(text.lower(), text)


def parse_set_cookie(header_value: str) -> dict | None:
    """Parse one Set-Cookie header. The cookie value is discarded."""
    if not header_value:
        return None
    parts = header_value.split(";")
    first = parts[0]
    if "=" in first:
        name = first.split("=", 1)[0].strip()
    else:
        name = first.strip()
    if not name:
        return None

    secure = False
    http_only = False
    same_site = None
    for attribute in parts[1:]:
        attribute = attribute.strip()
        if not attribute:
            continue
        key, sep, value = attribute.partition("=")
        key = key.strip().lower()
        if key == "secure":
            secure = True
        elif key == "httponly":
            http_only = True
        elif key == "samesite":
            same_site = normalise_same_site(value if sep else None)

    return {
        "name": name,
        "secure": secure,
        "http_only": http_only,
        "same_site": same_site,
    }


def parse_cookie_flags(raw) -> dict | None:
    """Parse one cookie from a Set-Cookie string or a flags mapping."""
    if isinstance(raw, str):
        return parse_set_cookie(raw)
    if isinstance(raw, Mapping):
        name = str(raw.get("name", "")).strip()
        if not name:
            return None
        return {
            "name": name,
            "secure": bool(raw.get("secure", False)),
            "http_only": bool(raw.get("http_only", False)),
            "same_site": normalise_same_site(raw.get("same_site")),
        }
    return None


def cookie_findings(cookie: dict) -> list[str]:
    """Return the flags missing from one cookie."""
    findings = []
    if not cookie.get("secure"):
        findings.append(MISSING_SECURE)
    if not cookie.get("http_only"):
        findings.append(MISSING_HTTP_ONLY)
    if cookie.get("same_site") is None:
        findings.append(MISSING_SAME_SITE)
    return findings


def assess_cookies(cookies) -> list[dict]:
    """Return cookie flags with findings. Cookie values never appear here."""
    results = []
    if not cookies:
        return results
    for raw in cookies:
        parsed = parse_cookie_flags(raw)
        if parsed is None:
            continue
        parsed["findings"] = cookie_findings(parsed)
        results.append(parsed)
    return results
