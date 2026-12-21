from core.parser import parse_csp_directives, parse_headers


def test_header_names_are_case_insensitive_and_canonical():
    headers = parse_headers(
        [
            ["content-security-policy", "default-src 'self'"],
            ["STRICT-TRANSPORT-SECURITY", "max-age=31536000"],
        ]
    )
    assert headers == {
        "Content-Security-Policy": ["default-src 'self'"],
        "Strict-Transport-Security": ["max-age=31536000"],
    }


def test_repeated_headers_keep_all_values_in_order():
    headers = parse_headers(
        [("Referrer-Policy", "unsafe-url"), ("referrer-policy", "same-origin")]
    )
    assert headers["Referrer-Policy"] == ["unsafe-url", "same-origin"]


def test_parse_raw_header_text():
    headers = parse_headers(
        "Content-Security-Policy: default-src 'self'\nX-Frame-Options: DENY\n"
    )
    assert headers["Content-Security-Policy"] == ["default-src 'self'"]
    assert headers["X-Frame-Options"] == ["DENY"]


def test_parse_headers_from_mapping():
    headers = parse_headers(
        {
            "Referrer-Policy": "same-origin",
            "X-Content-Type-Options": "nosniff",
            "X-Test": ["one", "two"],
        }
    )
    assert headers["Referrer-Policy"] == ["same-origin"]
    assert headers["x-test"] == ["one", "two"]


def test_unrecognised_header_names_are_lowercased():
    assert parse_headers([("Server", "nginx")]) == {"server": ["nginx"]}


def test_csp_directives_are_parsed_case_insensitively():
    directives = parse_csp_directives(
        "default-src 'self'; SCRIPT-SRC 'self' 'nonce-abc'; object-src 'none'"
    )
    assert directives == {
        "default-src": ["'self'"],
        "script-src": ["'self'", "'nonce-abc'"],
        "object-src": ["'none'"],
    }


def test_csp_first_repeated_directive_wins():
    directives = parse_csp_directives("script-src 'self'; script-src https:")
    assert directives["script-src"] == ["'self'"]


def test_csp_empty_policy_gives_no_directives():
    assert parse_csp_directives("") == {}
    assert parse_csp_directives(" ; ; ") == {}
