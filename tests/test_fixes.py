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


def claimed_headers(finding_id):
    if finding_id == "framing.missing":
        return ["X-Frame-Options"]
    if finding_id == "framing.weak":
        return ["Content-Security-Policy"]
    if finding_id == "framing.invalid":
        return ["Content-Security-Policy", "X-Frame-Options"]
    for prefix, headers in CLAIMED_HEADERS.items():
        if finding_id.startswith(prefix + "."):
            return headers
    raise AssertionError(f"No claimed header for {finding_id}")


def claimed_express(finding_id):
    if finding_id.startswith("csp.") or finding_id == "framing.weak":
        return "helmet.contentSecurityPolicy"
    if finding_id.startswith("hsts."):
        return "helmet.hsts"
    if finding_id == "framing.missing":
        return "helmet.frameguard"
    if finding_id == "framing.invalid":
        return "helmet.frameguard"
    if finding_id.startswith("xcto."):
        return "helmet.noSniff"
    if finding_id.startswith("referrer_policy."):
        return "helmet.referrerPolicy"
    if finding_id.startswith("permissions_policy."):
        return 'setHeader("Permissions-Policy"'
    raise AssertionError(f"No claimed express call for {finding_id}")


def test_every_rule_finding_has_a_case():
    case_ids = {finding_id for finding_id, _ in CASES}
    assert case_ids == set(FIXES)


@pytest.mark.parametrize("finding_id, headers", CASES)
def test_every_zero_or_partial_finding_gets_a_fix(finding_id, headers):
    result = assess(headers)
    assert finding_id in [finding["id"] for finding in result["findings"]]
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


def test_framing_invalid_fix_sets_frame_ancestors_none():
    fix = FIXES["framing.invalid"]
    assert "frame-ancestors 'none'" in fix["nginx"]
    assert "frame-ancestors 'none'" in fix["apache"]
    assert "frameAncestors" in fix["express"]
