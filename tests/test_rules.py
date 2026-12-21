import pytest

from core.rules import assess, classify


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


def ids(result):
    return [finding["id"] for finding in result["findings"]]


def lost(result):
    return sum(finding["points_lost"] for finding in result["findings"])


# Score, class and finding shape


def test_empty_headers_are_weak_with_all_findings():
    result = assess({})
    assert result["score"] == 0
    assert result["class"] == "weak"
    assert ids(result) == [
        "csp.missing",
        "hsts.missing",
        "framing.missing",
        "xcto.missing",
        "referrer_policy.missing",
        "permissions_policy.missing",
    ]
    assert lost(result) == 100


def test_all_strong_headers_score_100():
    result = assess(strong())
    assert result == {"score": 100, "class": "good", "findings": []}


def test_headers_are_case_insensitive():
    headers = [
        ["content-security-policy", "default-src 'self'; object-src 'none'"],
        ["strict-transport-security", "max-age=31536000"],
        ["x-frame-options", "DENY"],
        ["x-content-type-options", "nosniff"],
        ["referrer-policy", "same-origin"],
        ["permissions-policy", "camera=(self)"],
    ]
    assert assess(headers)["score"] == 100


def test_class_boundaries():
    assert classify(100) == "good"
    assert classify(70) == "good"
    assert classify(69) == "needs_review"
    assert classify(40) == "needs_review"
    assert classify(39) == "weak"
    assert classify(0) == "weak"


def test_finding_shape_and_points_match_score():
    result = assess(
        strong(
            **{
                "Content-Security-Policy": None,
                "Permissions-Policy": None,
            }
        )
    )
    assert result["score"] == 60
    assert result["class"] == "needs_review"
    assert lost(result) == 100 - result["score"]
    for finding in result["findings"]:
        assert set(finding) == {
            "id",
            "header",
            "severity",
            "points_lost",
            "message",
            "reason",
        }


# Content-Security-Policy


def csp_result(value):
    return assess(strong(**{"Content-Security-Policy": value}))


def test_csp_missing_is_zero():
    result = assess(strong(**{"Content-Security-Policy": None}))
    assert ids(result) == ["csp.missing"]
    assert result["score"] == 70


def test_csp_report_only_is_zero():
    result = assess(
        strong(
            **{
                "Content-Security-Policy": None,
                "Content-Security-Policy-Report-Only": "default-src 'self'",
            }
        )
    )
    assert ids(result) == ["csp.report_only"]
    assert result["score"] == 70


@pytest.mark.parametrize(
    "policy, expected_id",
    [
        ("img-src 'self'; object-src 'none'", "csp.no_script_directive"),
        ("", "csp.no_script_directive"),
        ("script-src *; object-src 'none'", "csp.unsafe_script_sources"),
        ("script-src http:; object-src 'none'", "csp.unsafe_script_sources"),
        ("script-src https:; object-src 'none'", "csp.unsafe_script_sources"),
        ("script-src data:; object-src 'none'", "csp.unsafe_script_sources"),
        ("script-src 'self' 'unsafe-inline'; object-src 'none'", "csp.unsafe_script_sources"),
        ("default-src 'self' 'unsafe-inline'; object-src 'none'", "csp.unsafe_script_sources"),
    ],
)
def test_csp_zero_cases(policy, expected_id):
    result = csp_result(policy)
    assert ids(result) == [expected_id]
    assert result["score"] == 70


def test_csp_unsafe_inline_allowed_with_nonce():
    result = csp_result(
        "script-src 'self' 'unsafe-inline' 'nonce-abc'; object-src 'none'"
    )
    assert result["score"] == 100


def test_csp_unsafe_eval_is_partial():
    result = csp_result("script-src 'self' 'unsafe-eval'; object-src 'none'")
    assert ids(result) == ["csp.weak"]
    assert result["score"] == 85


def test_csp_objects_not_blocked_is_partial():
    result = csp_result("script-src 'self'")
    assert ids(result) == ["csp.weak"]
    assert result["score"] == 85


def test_csp_objects_blocked_through_default_src_fallback():
    result = csp_result("default-src 'none'")
    assert result["score"] == 100


def test_csp_strict_dynamic_with_nonce_ignores_hosts_schemes_and_unsafe_inline():
    result = csp_result(
        "script-src 'strict-dynamic' 'nonce-abc' https: * 'unsafe-inline' example.com; object-src 'none'"
    )
    assert result["score"] == 100


def test_csp_strict_dynamic_with_hash_ignores_hosts():
    result = csp_result(
        "script-src 'strict-dynamic' 'sha256-abc123' https:; object-src 'none'"
    )
    assert result["score"] == 100


def test_csp_strict_dynamic_without_nonce_does_not_ignore_scheme():
    result = csp_result("script-src 'strict-dynamic' https:; object-src 'none'")
    assert ids(result) == ["csp.unsafe_script_sources"]
    assert result["score"] == 70


STRICT_CSP = "default-src 'self'; object-src 'none'"
LOOSE_CSP = "script-src * 'unsafe-eval'; object-src https:"


def csp_pair(first, second):
    headers = strong(**{"Content-Security-Policy": None})
    pairs = list(headers.items())
    pairs.append(("Content-Security-Policy", first))
    pairs.append(("Content-Security-Policy", second))
    return assess(pairs)


def test_csp_strict_then_loose_header_blocks_weaknesses():
    result = csp_pair(STRICT_CSP, LOOSE_CSP)
    assert result["score"] == 100
    assert result["findings"] == []


def test_csp_loose_then_strict_header_blocks_weaknesses():
    result = csp_pair(LOOSE_CSP, STRICT_CSP)
    assert result["score"] == 100
    assert result["findings"] == []


def test_csp_comma_separated_policies_strict_then_loose():
    result = csp_result(f"{STRICT_CSP}, {LOOSE_CSP}")
    assert result["score"] == 100


def test_csp_comma_separated_policies_loose_then_strict():
    result = csp_result(f"{LOOSE_CSP}, {STRICT_CSP}")
    assert result["score"] == 100


def test_csp_each_policy_can_block_a_different_weakness():
    first = "script-src 'self' 'unsafe-eval'; object-src 'none'"
    second = "script-src 'self'; object-src https:"
    result = csp_pair(first, second)
    assert result["score"] == 100


def test_csp_all_loose_policies_still_zero():
    result = csp_pair(LOOSE_CSP, "script-src https: 'unsafe-eval'; object-src data:")
    assert ids(result) == ["csp.unsafe_script_sources"]
    assert result["score"] == 70


def test_csp_report_only_policy_is_ignored_when_enforced_is_strong():
    headers = strong(**{"Content-Security-Policy": STRICT_CSP})
    headers["Content-Security-Policy-Report-Only"] = LOOSE_CSP
    assert assess(headers)["score"] == 100


def test_csp_report_only_policy_does_not_hide_enforced_weakness():
    headers = strong(
        **{
            "Content-Security-Policy": LOOSE_CSP,
            "Content-Security-Policy-Report-Only": STRICT_CSP,
        }
    )
    result = assess(headers)
    assert ids(result) == ["csp.unsafe_script_sources"]
    assert result["score"] == 70


# Strict-Transport-Security


def hsts_result(value):
    return assess(strong(**{"Strict-Transport-Security": value}))


def test_hsts_missing_is_zero():
    result = assess(strong(**{"Strict-Transport-Security": None}))
    assert ids(result) == ["hsts.missing"]
    assert result["score"] == 75


def test_hsts_zero_max_age_is_zero():
    result = hsts_result("max-age=0")
    assert ids(result) == ["hsts.zero_max_age"]
    assert result["score"] == 75


@pytest.mark.parametrize(
    "value",
    ["includeSubDomains", "max-age=abc", "max-age=-1", "max-age=31536000.5"],
)
def test_hsts_unreadable_is_zero(value):
    result = hsts_result(value)
    assert ids(result) == ["hsts.unreadable"]
    assert result["score"] == 75


@pytest.mark.parametrize("value", ["max-age=1", "max-age=86400", "max-age=31535999"])
def test_hsts_short_max_age_is_partial(value):
    result = hsts_result(value)
    assert ids(result) == ["hsts.short_max_age"]
    assert result["score"] == 85


@pytest.mark.parametrize(
    "value",
    ["max-age=31536000", "max-age=63072000; includeSubDomains", 'max-age="31536000"'],
)
def test_hsts_one_year_or_more_is_full(value):
    assert hsts_result(value)["score"] == 100


# Framing protection


def framing_result(csp=None, xfo=None):
    headers = {"X-Frame-Options": xfo}
    if csp is not None:
        headers["Content-Security-Policy"] = (
            f"default-src 'self'; object-src 'none'; {csp}"
        )
    return assess(strong(**headers))


def test_framing_missing_is_zero():
    result = assess(
        strong(
            **{
                "X-Frame-Options": None,
            }
        )
    )
    assert ids(result) == ["framing.missing"]
    assert result["score"] == 85


@pytest.mark.parametrize("value", ["DENY", "SAMEORIGIN", "sameorigin"])
def test_xfo_deny_or_sameorigin_is_full(value):
    assert assess(strong(**{"X-Frame-Options": value}))["score"] == 100


@pytest.mark.parametrize("value", ["ALLOW-FROM https://example.com", "ALLOWALL"])
def test_xfo_invalid_is_zero(value):
    result = assess(strong(**{"X-Frame-Options": value}))
    assert ids(result) == ["framing.invalid"]
    assert result["score"] == 85


def test_frame_ancestors_none_is_full_and_overrides_xfo():
    result = framing_result(csp="frame-ancestors 'none'", xfo="ALLOW-FROM https://x.test")
    assert result["score"] == 100


def test_frame_ancestors_self_is_full():
    assert framing_result(csp="frame-ancestors 'self'", xfo=None)["score"] == 100


def test_frame_ancestors_exact_host_is_full():
    result = framing_result(csp="frame-ancestors https://example.com", xfo=None)
    assert result["score"] == 100


def test_frame_ancestors_wildcard_subdomain_is_partial():
    result = framing_result(csp="frame-ancestors https://*.example.com", xfo=None)
    assert ids(result) == ["framing.weak"]
    assert result["score"] == 92


def test_frame_ancestors_wildcard_is_zero_and_overrides_xfo():
    result = framing_result(csp="frame-ancestors *", xfo="DENY")
    assert ids(result) == ["framing.invalid"]
    assert result["score"] == 85


def test_frame_ancestors_uses_strictest_policy():
    headers = strong(**{"Content-Security-Policy": None, "X-Frame-Options": None})
    pairs = list(headers.items()) + [
        ("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors *"),
        ("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'"),
    ]
    assert assess(pairs)["score"] == 100


# X-Content-Type-Options


def test_xcto_missing_is_zero():
    result = assess(strong(**{"X-Content-Type-Options": None}))
    assert ids(result) == ["xcto.missing"]
    assert result["score"] == 90


def test_xcto_wrong_value_is_zero():
    result = assess(strong(**{"X-Content-Type-Options": "sniff"}))
    assert ids(result) == ["xcto.invalid"]
    assert result["score"] == 90


def test_xcto_nosniff_is_full_case_insensitively():
    assert assess(strong(**{"X-Content-Type-Options": "NOSNIFF"}))["score"] == 100


# Referrer-Policy


def referrer_result(value):
    return assess(strong(**{"Referrer-Policy": value}))


@pytest.mark.parametrize(
    "value",
    [
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    ],
)
def test_referrer_full_values(value):
    assert referrer_result(value)["score"] == 100


@pytest.mark.parametrize(
    "value",
    ["origin", "origin-when-cross-origin", "no-referrer-when-downgrade"],
)
def test_referrer_partial_values(value):
    result = referrer_result(value)
    assert ids(result) == ["referrer_policy.weak"]
    assert result["score"] == 95


def test_referrer_missing_is_zero():
    result = assess(strong(**{"Referrer-Policy": None}))
    assert ids(result) == ["referrer_policy.missing"]
    assert result["score"] == 90


def test_referrer_unsafe_url_is_zero():
    result = referrer_result("unsafe-url")
    assert ids(result) == ["referrer_policy.unsafe_url"]
    assert result["score"] == 90


def test_referrer_unrecognised_is_zero():
    result = referrer_result("bogus")
    assert ids(result) == ["referrer_policy.invalid"]
    assert result["score"] == 90


def test_referrer_uses_last_recognised_value_in_list():
    assert referrer_result("unsafe-url, strict-origin-when-cross-origin")["score"] == 100


def test_referrer_unsafe_url_last_is_zero():
    result = referrer_result("strict-origin-when-cross-origin, unsafe-url")
    assert ids(result) == ["referrer_policy.unsafe_url"]
    assert result["score"] == 90


def test_referrer_ignores_unknown_tokens_after_last_recognised():
    assert referrer_result("same-origin, bogus")["score"] == 100


def test_referrer_uses_last_recognised_across_repeated_headers():
    headers = strong(**{"Referrer-Policy": None})
    pairs = list(headers.items()) + [
        ("Referrer-Policy", "unsafe-url"),
        ("Referrer-Policy", "same-origin"),
    ]
    assert assess(pairs)["score"] == 100


# Permissions-Policy


def permissions_result(value):
    return assess(strong(**{"Permissions-Policy": value}))


def test_permissions_missing_is_zero():
    result = assess(strong(**{"Permissions-Policy": None}))
    assert ids(result) == ["permissions_policy.missing"]
    assert result["score"] == 90


@pytest.mark.parametrize("value", ["yes", "geolocation", "camera=() junk", ""])
def test_permissions_unreadable_is_zero(value):
    result = permissions_result(value)
    assert ids(result) == ["permissions_policy.unreadable"]
    assert result["score"] == 90


@pytest.mark.parametrize(
    "value",
    [
        "geolocation=()",
        "camera=(self)",
        "camera=(self https://example.com)",
        "geolocation=(), camera=(self)",
    ],
)
def test_permissions_full_values(value):
    assert permissions_result(value)["score"] == 100


@pytest.mark.parametrize(
    "value",
    [
        "camera=*",
        "camera=(*)",
        "camera=(self), microphone=*",
        "geolocation=(), camera=*",
    ],
)
def test_permissions_weak_cases(value):
    result = permissions_result(value)
    assert ids(result) == ["permissions_policy.weak"]
    assert result["score"] == 95


def test_permissions_present_but_no_restricted_feature_is_partial():
    # An empty or unreadable entry list is zero; a readable feature with
    # only a non-self origin still counts as present but not full.
    result = permissions_result("camera=(https://example.com)")
    assert ids(result) == ["permissions_policy.weak"]
    assert result["score"] == 95


def test_permissions_wildcard_is_partial():
    result = permissions_result("camera=(self), microphone=*")
    assert ids(result) == ["permissions_policy.weak"]
    assert result["score"] == 95
