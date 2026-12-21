"""Fix suggestions for every zero or partial finding."""

CSP_WARNING = (
    "Test a new CSP in report-only mode first. A wrong policy can break the site."
)
HSTS_WARNING = (
    "Browsers remember HSTS for the max-age time. Test with a short max-age first."
)
GENERAL_WARNING = "Reload the server and check the site after the change."

CSP_VALUE = "default-src 'self'; object-src 'none'; base-uri 'self'"
HSTS_VALUE = "max-age=31536000; includeSubDomains"
REFERRER_VALUE = "strict-origin-when-cross-origin"
PERMISSIONS_VALUE = "geolocation=(), camera=(), microphone=()"


def _nginx(header: str, value: str) -> str:
    return f'add_header {header} "{value}" always;'


def _apache(header: str, value: str) -> str:
    return f'Header always set {header} "{value}"'


def _express_csp_strong() -> str:
    return (
        "app.use(helmet.contentSecurityPolicy({ directives: { "
        "defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"], "
        "baseUri: [\"'self'\"] } }));"
    )


def _express_frame_ancestors() -> str:
    return (
        "app.use(helmet.contentSecurityPolicy({ directives: { "
        "frameAncestors: [\"'none'\"] } }));"
    )


def _fix(nginx: str, apache: str, express: str, warning: str = GENERAL_WARNING) -> dict:
    return {
        "nginx": nginx,
        "apache": apache,
        "express": express,
        "warning": warning,
    }


def _csp_fix(warning: str = CSP_WARNING) -> dict:
    return _fix(
        _nginx("Content-Security-Policy", CSP_VALUE),
        _apache("Content-Security-Policy", CSP_VALUE),
        _express_csp_strong(),
        warning,
    )


def _hsts_fix() -> dict:
    return _fix(
        _nginx("Strict-Transport-Security", HSTS_VALUE),
        _apache("Strict-Transport-Security", HSTS_VALUE),
        "app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));",
        HSTS_WARNING,
    )


def _framing_deny_fix() -> dict:
    return _fix(
        _nginx("X-Frame-Options", "DENY"),
        _apache("X-Frame-Options", "DENY"),
        'app.use(helmet.frameguard({ action: "deny" }));',
    )


def _framing_ancestors_fix() -> dict:
    return _fix(
        _nginx("Content-Security-Policy", "frame-ancestors 'none'"),
        _apache("Content-Security-Policy", "frame-ancestors 'none'"),
        _express_frame_ancestors(),
        "Merge this directive into your existing CSP. "
        "Test a new CSP in report-only mode first. A wrong policy can break the site.",
    )


def _framing_invalid_fix() -> dict:
    return _fix(
        _nginx("Content-Security-Policy", "frame-ancestors 'none'")
        + "\n"
        + _nginx("X-Frame-Options", "DENY"),
        _apache("Content-Security-Policy", "frame-ancestors 'none'")
        + "\n"
        + _apache("X-Frame-Options", "DENY"),
        'app.use(helmet.frameguard({ action: "deny" }));\n'
        + _express_frame_ancestors(),
        "Remove the old framing value. "
        "Test a new CSP in report-only mode first. A wrong policy can break the site.",
    )


def _xcto_fix() -> dict:
    return _fix(
        _nginx("X-Content-Type-Options", "nosniff"),
        _apache("X-Content-Type-Options", "nosniff"),
        "app.use(helmet.noSniff());",
    )


def _referrer_fix() -> dict:
    return _fix(
        _nginx("Referrer-Policy", REFERRER_VALUE),
        _apache("Referrer-Policy", REFERRER_VALUE),
        f'app.use(helmet.referrerPolicy({{ policy: "{REFERRER_VALUE}" }}));',
    )


def _permissions_fix() -> dict:
    return _fix(
        _nginx("Permissions-Policy", PERMISSIONS_VALUE),
        _apache("Permissions-Policy", PERMISSIONS_VALUE),
        "app.use((req, res, next) => { "
        f'res.setHeader("Permissions-Policy", "{PERMISSIONS_VALUE}"); '
        "next(); });",
        "Check that the listed features are not needed by the site.",
    )


FIXES = {
    "csp.missing": _csp_fix(),
    "csp.report_only": _csp_fix(
        "An enforced policy must use Content-Security-Policy, not the report-only "
        "header. Test the policy in report-only mode first. A wrong policy can break the site."
    ),
    "csp.no_script_directive": _csp_fix(),
    "csp.unsafe_script_sources": _csp_fix(),
    "csp.weak": _csp_fix(),
    "hsts.missing": _hsts_fix(),
    "hsts.unreadable": _hsts_fix(),
    "hsts.zero_max_age": _hsts_fix(),
    "hsts.short_max_age": _hsts_fix(),
    "framing.missing": _framing_deny_fix(),
    "framing.weak": _framing_ancestors_fix(),
    "framing.invalid": _framing_invalid_fix(),
    "xcto.missing": _xcto_fix(),
    "xcto.invalid": _xcto_fix(),
    "referrer_policy.missing": _referrer_fix(),
    "referrer_policy.invalid": _referrer_fix(),
    "referrer_policy.weak": _referrer_fix(),
    "referrer_policy.unsafe_url": _referrer_fix(),
    "permissions_policy.missing": _permissions_fix(),
    "permissions_policy.unreadable": _permissions_fix(),
    "permissions_policy.weak": _permissions_fix(),
}


def get_fix(finding_id: str) -> dict:
    """Return the fix for a finding id."""
    if finding_id not in FIXES:
        raise KeyError(f"No fix for finding: {finding_id}")
    return dict(FIXES[finding_id])


def add_fixes(result: dict) -> dict:
    """Return a copy of an assessment with a fix on every finding."""
    fixed = dict(result)
    findings = []
    for finding in result.get("findings", []):
        item = dict(finding)
        item["fix"] = get_fix(finding["id"])
        findings.append(item)
    fixed["findings"] = findings
    return fixed
