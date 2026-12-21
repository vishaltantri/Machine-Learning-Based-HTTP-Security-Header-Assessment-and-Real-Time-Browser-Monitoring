import re

import pytest

from core.fixes import FIXES, add_fixes, get_fix
from core.rules import assess


def strong(**overrides):
    headers = {
        "Content-Security-Policy": "default-src 'self'; object-src 'none'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), camera=(self)",
    }
    headers.update(overrides)
    return {name: value for name, value in headers.items() if value is not None}


CASES = [
    ("csp.missing", strong(**{"Content-Security-Policy": None})),
    (
        "csp.report_only",
        strong(
            **{
                "Content-Security-Policy": None,
                "Content-Security-Policy-Report-Only": "default-src 'self'",
            }
        ),
    ),
    (
        "csp.no_script_directive",
        strong(**{"Content-Security-Policy": "img-src 'self'; object-src 'none'"}),
    ),
    (
        "csp.unsafe_script_sources",
        strong(
            **{"Content-Security-Policy": "script-src *; object-src 'none'"}
        ),
    ),
    (
        "csp.weak",
        strong(
            **{
                "Content-Security-Policy": (
                    "script-src 'self' 'unsafe-eval'; object-src 'none'"
                )
            }
        ),
    ),
    ("hsts.missing", strong(**{"Strict-Transport-Security": None})),
    (
        "hsts.unreadable",
        strong(**{"Strict-Transport-Security": "max-age=abc"}),
    ),
    (
        "hsts.zero_max_age",
        strong(**{"Strict-Transport-Security": "max-age=0"}),
    ),
    (
        "hsts.short_max_age",
        strong(**{"Strict-Transport-Security": "max-age=86400"}),
    ),
    ("framing.missing", strong(**{"X-Frame-Options": None})),
    (
        "framing.weak",
        strong(
            **{
                "X-Frame-Options": None,
                "Content-Security-Policy": (
                    "default-src 'self'; object-src 'none'; "
                    "frame-ancestors https://*.example.com"
                ),
            }
        ),
    ),
    (
        "framing.invalid",
        strong(**{"X-Frame-Options": "ALLOW-FROM https://example.com"}),
    ),
    ("xcto.missing", strong(**{"X-Content-Type-Options": None})),
    (
        "xcto.invalid",
        strong(**{"X-Content-Type-Options": "sniff"}),
    ),
    ("referrer_policy.missing", strong(**{"Referrer-Policy": None})),
    (
        "referrer_policy.invalid",
        strong(**{"Referrer-Policy": "bogus"}),
    ),
    (
        "referrer_policy.weak",
        strong(**{"Referrer-Policy": "origin"}),
    ),
    (
        "referrer_policy.unsafe_url",
        strong(**{"Referrer-Policy": "unsafe-url"}),
    ),
    ("permissions_policy.missing", strong(**{"Permissions-Policy": None})),
    (
        "permissions_policy.unreadable",
        strong(**{"Permissions-Policy": "yes"}),
    ),
    (
        "permissions_policy.weak",
        strong(**{"Permissions-Policy": "camera=(*)"}),
    ),
]

CLAIMED_HEADERS = {
    "csp": ["Content-Security-Policy"],
    "hsts": ["Strict-Transport-Security"],
    "xcto": ["X-Content-Type-Options"],
    "referrer_policy": ["Referrer-Policy"],
    "permissions_policy": ["Permissions-Policy"],
}

HEADER_RUBRIC_PREFIX = {
    "Content-Security-Policy": "csp",
    "Strict-Transport-Security": "hsts",
    "X-Frame-Options": "framing",
    "X-Content-Type-Options": "xcto",
    "Referrer-Policy": "referrer_policy",
    "Permissions-Policy": "permissions_policy",
}

NGINX_LINE = re.compile(r'^add_header (\S+) "(.*)" always;$')
APACHE_LINE = re.compile(r'^Header always set (\S+) "(.*)"$')


def ids(result):
    return [finding["id"] for finding in result["findings"]]


def claimed_headers(finding_id):
    if finding_id == "framing.missing":
        return ["X-Frame-Options"]
    if finding_id in ("framing.weak", "framing.invalid"):
        return ["Content-Security-Policy"]
    for prefix, headers in CLAIMED_HEADERS.items():
        if finding_id.startswith(prefix + "."):
            return headers
    raise AssertionError(f"No claimed header for {finding_id}")


def claimed_express(finding_id):
    if finding_id.startswith("csp."):
        return "helmet.contentSecurityPolicy"
    if finding_id.startswith("hsts."):
        return "helmet.hsts"
    if finding_id == "framing.missing":
        return "helmet.frameguard"
    if finding_id in ("framing.weak", "framing.invalid"):
        return "helmet.contentSecurityPolicy"
    if finding_id.startswith("xcto."):
        return "helmet.noSniff"
    if finding_id.startswith("referrer_policy."):
        return "helmet.referrerPolicy"
    if finding_id.startswith("permissions_policy."):
        return 'setHeader("Permissions-Policy"'
    raise AssertionError(f"No claimed express call for {finding_id}")


def replace_or_add(headers, header, value):
    updated = {
        name: existing
        for name, existing in headers.items()
        if name.lower() != header.lower()
    }
    updated[header] = value
    return updated


def test_every_rule_finding_has_a_case():
    case_ids = {finding_id for finding_id, _ in CASES}
    assert case_ids == set(FIXES)


@pytest.mark.parametrize("finding_id, headers", CASES)
def test_every_zero_or_partial_finding_gets_a_fix(finding_id, headers):
    result = assess(headers)
    assert finding_id in ids(result)
    fixed = add_fixes(result)
    for finding in fixed["findings"]:
        fix = finding["fix"]
        assert set(fix) == {"nginx", "apache", "express", "warning"}
        assert all(isinstance(value, str) and value for value in fix.values())


def test_add_fixes_does_not_change_the_input():
    result = assess({})
    fixed = add_fixes(result)
    assert len(fixed["findings"]) == len(result["findings"])
    assert all("fix" not in finding for finding in result["findings"])
    assert all("fix" in finding for finding in fixed["findings"])


def test_get_fix_rejects_unknown_id():
    with pytest.raises(KeyError):
        get_fix("does.not.exist")


@pytest.mark.parametrize("finding_id, headers", CASES)
def test_snippets_set_the_header_they_claim(finding_id, headers):
    fix = get_fix(finding_id)
    for header in claimed_headers(finding_id):
        assert f'add_header {header} "' in fix["nginx"]
        assert f'Header always set {header} "' in fix["apache"]
    assert claimed_express(finding_id) in fix["express"]


@pytest.mark.parametrize("finding_id, headers", CASES)
def test_applying_the_fix_gives_that_header_full_points(finding_id, headers):
    fix = get_fix(finding_id)
    nginx_match = NGINX_LINE.match(fix["nginx"])
    assert nginx_match, fix["nginx"]
    header, value = nginx_match.group(1), nginx_match.group(2)

    apache_match = APACHE_LINE.match(fix["apache"])
    assert apache_match, fix["apache"]
    assert apache_match.group(1) == header
    assert apache_match.group(2) == value

    # A real server replaces an existing header line, or adds it if missing.
    applied = replace_or_add(headers, header, value)
    result = assess(applied)
    assert finding_id not in ids(result)
    prefix = HEADER_RUBRIC_PREFIX[header]
    assert not any(
        finding["id"].startswith(prefix + ".") for finding in result["findings"]
    ), result["findings"]
    assert result["score"] == 100


@pytest.mark.parametrize("finding_id", sorted(FIXES))
def test_fix_warning_says_replace_not_add(finding_id):
    warning = FIXES[finding_id]["warning"].lower()
    assert "replace" in warning
    assert "do not add a second" in warning


def test_snippet_values_are_strong():
    assert "default-src 'self'" in FIXES["csp.missing"]["nginx"]
    assert "object-src 'none'" in FIXES["csp.missing"]["nginx"]
    for finding_id, fix in FIXES.items():
        if finding_id.startswith("hsts."):
            assert "max-age=31536000" in fix["nginx"]
        if finding_id.startswith("xcto."):
            assert "nosniff" in fix["nginx"]
        if finding_id.startswith("referrer_policy."):
            assert "strict-origin-when-cross-origin" in fix["nginx"]
        if finding_id.startswith("permissions_policy."):
            assert "geolocation=()" in fix["nginx"]


@pytest.mark.parametrize(
    "finding_id", sorted(key for key in FIXES if key.startswith("csp."))
)
def test_csp_fix_warns_about_report_only(finding_id):
    assert "report-only" in FIXES[finding_id]["warning"].lower()


def test_frame_ancestors_fixes_set_full_csp_with_none():
    for finding_id in ("framing.weak", "framing.invalid"):
        fix = FIXES[finding_id]
        assert "frame-ancestors 'none'" in fix["nginx"]
        assert "default-src 'self'" in fix["nginx"]
        assert "frame-ancestors 'none'" in fix["apache"]
        assert "frameAncestors" in fix["express"]
