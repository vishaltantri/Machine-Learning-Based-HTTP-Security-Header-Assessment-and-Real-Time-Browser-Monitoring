import json

from core.cookies import assess_cookies, parse_set_cookie

SECRET = "SUPER_SECRET_COOKIE_VALUE_12345"


def test_set_cookie_flags_are_parsed_case_insensitively():
    cookie = parse_set_cookie(
        f"session={SECRET}; Path=/; secure; HTTPONLY; samesite=lax"
    )
    assert cookie == {
        "name": "session",
        "secure": True,
        "http_only": True,
        "same_site": "Lax",
    }


def test_set_cookie_value_is_discarded():
    cookie = parse_set_cookie(f"session={SECRET}")
    assert "value" not in cookie
    assert SECRET not in json.dumps(cookie)


def test_missing_flags_are_reported():
    result = assess_cookies([f"session={SECRET}; Path=/"])
    assert result == [
        {
            "name": "session",
            "secure": False,
            "http_only": False,
            "same_site": None,
            "findings": ["missing_secure", "missing_http_only", "missing_same_site"],
        }
    ]


def test_only_missing_flags_are_reported():
    result = assess_cookies([f"id={SECRET}; Secure; SameSite=None"])
    assert result[0]["findings"] == ["missing_http_only"]


def test_samesite_none_counts_as_explicit():
    result = assess_cookies([f"id={SECRET}; Secure; HttpOnly; SameSite=None"])
    assert result[0]["findings"] == []
    assert result[0]["same_site"] == "None"


def test_empty_samesite_is_treated_as_missing():
    result = assess_cookies([f"id={SECRET}; Secure; HttpOnly; SameSite="])
    assert result[0]["findings"] == ["missing_same_site"]


def test_flag_mapping_drops_value_field():
    result = assess_cookies(
        [
            {
                "name": "session",
                "value": SECRET,
                "secure": True,
                "http_only": False,
                "same_site": "Strict",
            }
        ]
    )
    assert result[0] == {
        "name": "session",
        "secure": True,
        "http_only": False,
        "same_site": "Strict",
        "findings": ["missing_http_only"],
    }
    assert SECRET not in json.dumps(result)


def test_no_cookie_value_in_any_output():
    raw = [
        f"session={SECRET}; Path=/; HttpOnly",
        {"name": "theme", "value": SECRET + "2", "secure": False},
    ]
    result = assess_cookies(raw)
    text = json.dumps(result)
    assert SECRET not in text
    assert "value" not in text
    assert all(
        set(cookie) == {"name", "secure", "http_only", "same_site", "findings"}
        for cookie in result
    )


def test_cookie_without_value_keeps_name_and_flags():
    cookie = parse_set_cookie("session; Secure; HttpOnly; SameSite=Strict")
    assert cookie == {
        "name": "session",
        "secure": True,
        "http_only": True,
        "same_site": "Strict",
    }


def test_empty_cookie_is_ignored():
    assert assess_cookies(["", "; Secure", "=value"]) == []
    assert assess_cookies(None) == []
