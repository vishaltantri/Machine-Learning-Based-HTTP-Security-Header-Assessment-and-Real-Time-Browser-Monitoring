"""Parse HTTP header input and CSP directives."""

from collections.abc import Mapping

SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "content-security-policy-report-only": "Content-Security-Policy-Report-Only",
    "strict-transport-security": "Strict-Transport-Security",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


def _canonical_name(name: str) -> str:
    key = name.strip().lower()
    return SECURITY_HEADERS.get(key, key)


def _iter_text_lines(text: str):
    for line in text.splitlines():
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        if name.strip():
            yield name, value


def _iter_pairs(raw):
    if isinstance(raw, Mapping):
        for name, value in raw.items():
            if isinstance(value, (list, tuple)):
                for item in value:
                    yield name, item
            else:
                yield name, value
        return
    for item in raw:
        try:
            name, value = item
        except (TypeError, ValueError):
            continue
        yield name, value


def parse_headers(raw) -> dict[str, list[str]]:
    """Parse headers into canonical names mapped to lists of values.

    Accepts header text, a mapping, or a list of (name, value) pairs.
    Names are case-insensitive. Repeated headers keep every value in order.
    """
    headers: dict[str, list[str]] = {}
    if raw is None:
        return headers

    if isinstance(raw, str):
        pairs = _iter_text_lines(raw)
    else:
        pairs = _iter_pairs(raw)

    for name, value in pairs:
        if not isinstance(name, str) or not name.strip():
            continue
        if not isinstance(value, str):
            value = str(value)
        headers.setdefault(_canonical_name(name), []).append(value.strip())
    return headers


def parse_csp_directives(value: str) -> dict[str, list[str]]:
    """Parse a CSP value into directive names mapped to source lists.

    Directive names are lowercased. Sources keep their original case.
    If a directive appears twice, the first one wins, as browsers do.
    """
    directives: dict[str, list[str]] = {}
    if not value:
        return directives
    for part in value.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name in directives:
            continue
        directives[name] = tokens[1:]
    return directives
