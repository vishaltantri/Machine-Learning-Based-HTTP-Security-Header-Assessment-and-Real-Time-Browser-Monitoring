"""Score HTTP security headers with the HeaderGuard rubric."""

from dataclasses import dataclass

from core.parser import parse_csp_directives, parse_headers

CSP_HEADER = "Content-Security-Policy"
CSP_REPORT_ONLY_HEADER = "Content-Security-Policy-Report-Only"
HSTS_HEADER = "Strict-Transport-Security"
XFO_HEADER = "X-Frame-Options"
XCTO_HEADER = "X-Content-Type-Options"
REFERRER_HEADER = "Referrer-Policy"
PERMISSIONS_HEADER = "Permissions-Policy"
FRAMING_LABEL = "Framing protection"

UNSAFE_SCRIPT_SOURCES = {"*", "http:", "https:", "data:"}

FULL_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
PARTIAL_REFERRER_POLICIES = {
    "origin",
    "origin-when-cross-origin",
    "no-referrer-when-downgrade",
}
RECOGNISED_REFERRER_POLICIES = (
    FULL_REFERRER_POLICIES | PARTIAL_REFERRER_POLICIES | {"unsafe-url"}
)


@dataclass(frozen=True)
class Outcome:
    """Result for one rubric row."""

    header: str
    points: int
    max_points: int
    severity: str
    finding_id: str | None = None
    message: str | None = None
    reason: str | None = None

    def finding(self) -> dict | None:
        if self.finding_id is None:
            return None
        return {
            "id": self.finding_id,
            "header": self.header,
            "severity": self.severity,
            "points_lost": self.max_points - self.points,
            "message": self.message,
            "reason": self.reason,
        }


def _first(headers: dict[str, list[str]], name: str) -> str | None:
    values = headers.get(name)
    return values[0] if values else None


def _has_nonce_or_hash(sources: list[str]) -> bool:
    for source in sources:
        if (
            source.startswith("'nonce-")
            or source.startswith("'sha256-")
            or source.startswith("'sha384-")
            or source.startswith("'sha512-")
        ):
            return True
    return False


def enforced_csp_policies(headers: dict[str, list[str]]) -> list[str]:
    """Return every enforced CSP policy.

    Repeated headers and comma-separated policies are all enforced.
    Report-only headers are ignored.
    """
    policies = []
    for value in headers.get(CSP_HEADER, []):
        for part in value.split(","):
            part = part.strip()
            if part:
                policies.append(part)
    return policies


@dataclass(frozen=True)
class CspPolicy:
    """What one enforced CSP policy blocks."""

    has_script_directive: bool
    blocks_unsafe_scripts: bool
    blocks_unsafe_eval: bool
    blocks_objects: bool


def analyze_csp_policy(value: str) -> CspPolicy:
    """Check what one enforced CSP policy blocks."""
    directives = parse_csp_directives(value)
    script_sources = directives.get("script-src", directives.get("default-src"))
    object_sources = directives.get("object-src", directives.get("default-src"))
    blocks_objects = (
        object_sources is not None
        and [source.lower() for source in object_sources] == ["'none'"]
    )
    if script_sources is None:
        return CspPolicy(False, False, False, blocks_objects)

    sources = [source.lower() for source in script_sources]
    has_trust = _has_nonce_or_hash(sources)
    if "'strict-dynamic'" in sources and has_trust:
        # Ignore host sources, scheme sources and 'unsafe-inline'.
        effective = [
            source
            for source in sources
            if source.startswith("'") and source != "'unsafe-inline'"
        ]
    else:
        effective = sources

    allows_unsafe_source = any(
        source in UNSAFE_SCRIPT_SOURCES for source in effective
    )
    if "'unsafe-inline'" in effective and not has_trust:
        allows_unsafe_source = True

    return CspPolicy(
        has_script_directive=True,
        blocks_unsafe_scripts=not allows_unsafe_source,
        blocks_unsafe_eval="'unsafe-eval'" not in sources,
        blocks_objects=blocks_objects,
    )


def evaluate_csp(headers: dict[str, list[str]]) -> Outcome:
    """Score Content-Security-Policy: 30 full, 15 partial, 0 zero."""
    max_points = 30
    if not headers.get(CSP_HEADER):
        if _first(headers, CSP_REPORT_ONLY_HEADER) is not None:
            return Outcome(
                CSP_HEADER, 0, max_points, "high", "csp.report_only",
                "Content-Security-Policy is report-only.",
                "A report-only policy reports problems but blocks nothing.",
            )
        return Outcome(
            CSP_HEADER, 0, max_points, "high", "csp.missing",
            "Content-Security-Policy is missing.",
            "Without a CSP, the browser does not limit where scripts load from.",
        )

    policies = enforced_csp_policies(headers) or [""]
    analyses = [analyze_csp_policy(policy) for policy in policies]

    if not any(item.has_script_directive for item in analyses):
        return Outcome(
            CSP_HEADER, 0, max_points, "high", "csp.no_script_directive",
            "The CSP has no script-src or default-src directive.",
            "The browser does not restrict scripts without a script directive.",
        )

    # All enforced policies apply. A weakness counts only if no policy blocks it.
    if not any(item.blocks_unsafe_scripts for item in analyses):
        return Outcome(
            CSP_HEADER, 0, max_points, "high", "csp.unsafe_script_sources",
            "The CSP allows unsafe script sources.",
            "Scripts can load from a wildcard, a scheme, data: or 'unsafe-inline'.",
        )

    unsafe_eval = not any(item.blocks_unsafe_eval for item in analyses)
    objects_blocked = any(item.blocks_objects for item in analyses)
    if unsafe_eval or not objects_blocked:
        problems = []
        if unsafe_eval:
            problems.append("The CSP allows 'unsafe-eval'.")
        if not objects_blocked:
            problems.append("The CSP does not block objects with object-src 'none'.")
        return Outcome(
            CSP_HEADER, 15, max_points, "medium", "csp.weak",
            "The CSP has one weakness.",
            " ".join(problems),
        )

    return Outcome(CSP_HEADER, max_points, max_points, "high")


def _parse_max_age(value: str) -> int | None:
    for part in value.split(";"):
        name, sep, raw = part.partition("=")
        if sep and name.strip().lower() == "max-age":
            raw = raw.strip().strip('"')
            if raw.isdigit():
                return int(raw)
            return None
    return None


def evaluate_hsts(headers: dict[str, list[str]]) -> Outcome:
    """Score Strict-Transport-Security: 25 full, 10 partial, 0 zero."""
    max_points = 25
    value = _first(headers, HSTS_HEADER)
    if value is None:
        return Outcome(
            HSTS_HEADER, 0, max_points, "medium", "hsts.missing",
            "Strict-Transport-Security is missing.",
            "The browser is not told to use HTTPS only.",
        )
    age = _parse_max_age(value)
    if age is None:
        return Outcome(
            HSTS_HEADER, 0, max_points, "medium", "hsts.unreadable",
            "HSTS max-age is unreadable.",
            "The max-age value is missing or not a number.",
        )
    if age == 0:
        return Outcome(
            HSTS_HEADER, 0, max_points, "medium", "hsts.zero_max_age",
            "HSTS max-age is 0.",
            "max-age=0 turns off HSTS in the browser.",
        )
    if age >= 31536000:
        return Outcome(HSTS_HEADER, max_points, max_points, "medium")
    return Outcome(
        HSTS_HEADER, 10, max_points, "medium", "hsts.short_max_age",
        "HSTS max-age is shorter than one year.",
        "A short max-age protects the browser for less time.",
    )


def _is_exact_host(token: str) -> bool:
    if not token or token.startswith("'") or "*" in token:
        return False
    if token.endswith(":"):
        return False
    host = token.split("://", 1)[1] if "://" in token else token
    host = host.split("/", 1)[0]
    if host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    return "." in host or host == "localhost"


def _is_wildcard_subdomain(token: str) -> bool:
    host = token.split("://", 1)[1] if "://" in token else token
    return host.startswith("*.")


def _score_frame_ancestors(frame_ancestors: list[str]) -> Outcome:
    max_points = 15
    values = [source.lower() for source in frame_ancestors]
    if not values:
        return Outcome(
            FRAMING_LABEL, 0, max_points, "medium", "framing.invalid",
            "The frame-ancestors directive is empty.",
            "The browser ignores an empty frame-ancestors value.",
        )
    if any(value == "*" or value in ("http:", "https:", "data:") for value in values):
        return Outcome(
            FRAMING_LABEL, 0, max_points, "medium", "framing.invalid",
            "frame-ancestors allows any site.",
            "A wildcard or scheme source lets any site frame this page.",
        )
    if any(_is_wildcard_subdomain(value) for value in values):
        return Outcome(
            FRAMING_LABEL, 7, max_points, "medium", "framing.weak",
            "frame-ancestors allows a wildcard subdomain.",
            "Any subdomain of a domain can frame this page.",
        )
    if "'none'" in values or "'self'" in values or any(
        _is_exact_host(value) for value in values
    ):
        return Outcome(FRAMING_LABEL, max_points, max_points, "medium")
    return Outcome(
        FRAMING_LABEL, 0, max_points, "medium", "framing.invalid",
        "frame-ancestors has no usable value.",
        "The value does not block framing in a way this rubric accepts.",
    )


def evaluate_framing(headers: dict[str, list[str]]) -> Outcome:
    """Score framing protection: 15 full, 7 partial, 0 zero."""
    max_points = 15
    frame_ancestors = []
    for policy in enforced_csp_policies(headers):
        directives = parse_csp_directives(policy)
        if "frame-ancestors" in directives:
            frame_ancestors.append(directives["frame-ancestors"])

    if frame_ancestors:
        outcomes = [_score_frame_ancestors(values) for values in frame_ancestors]
        return max(outcomes, key=lambda outcome: outcome.points)

    xfo = _first(headers, XFO_HEADER)
    if xfo is None:
        return Outcome(
            FRAMING_LABEL, 0, max_points, "medium", "framing.missing",
            "Framing protection is missing.",
            "There is no CSP frame-ancestors directive and no X-Frame-Options header.",
        )
    if xfo.strip().lower() in ("deny", "sameorigin"):
        return Outcome(FRAMING_LABEL, max_points, max_points, "medium")
    return Outcome(
        FRAMING_LABEL, 0, max_points, "medium", "framing.invalid",
        "X-Frame-Options has an invalid value.",
        "Use DENY or SAMEORIGIN. ALLOW-FROM is obsolete and not accepted.",
    )


def evaluate_xcto(headers: dict[str, list[str]]) -> Outcome:
    """Score X-Content-Type-Options: 10 for nosniff, 0 else."""
    max_points = 10
    value = _first(headers, XCTO_HEADER)
    if value is None:
        return Outcome(
            XCTO_HEADER, 0, max_points, "low", "xcto.missing",
            "X-Content-Type-Options is missing.",
            "The browser may sniff the content type.",
        )
    if value.strip().lower() == "nosniff":
        return Outcome(XCTO_HEADER, max_points, max_points, "low")
    return Outcome(
        XCTO_HEADER, 0, max_points, "low", "xcto.invalid",
        "X-Content-Type-Options is not nosniff.",
        "The only useful value is nosniff.",
    )


def _last_recognised_referrer(headers: dict[str, list[str]]) -> str | None:
    last = None
    for value in headers.get(REFERRER_HEADER, []):
        for token in value.split(","):
            token = token.strip().lower()
            if token in RECOGNISED_REFERRER_POLICIES:
                last = token
    return last


def evaluate_referrer_policy(headers: dict[str, list[str]]) -> Outcome:
    """Score Referrer-Policy: 10 full, 5 partial, 0 zero."""
    max_points = 10
    value = _first(headers, REFERRER_HEADER)
    if value is None:
        return Outcome(
            REFERRER_HEADER, 0, max_points, "low", "referrer_policy.missing",
            "Referrer-Policy is missing.",
            "The browser uses its default referrer policy.",
        )
    policy = _last_recognised_referrer(headers)
    if policy is None:
        return Outcome(
            REFERRER_HEADER, 0, max_points, "low", "referrer_policy.invalid",
            "Referrer-Policy has no recognised value.",
            "The header value is empty or unknown.",
        )
    if policy in FULL_REFERRER_POLICIES:
        return Outcome(REFERRER_HEADER, max_points, max_points, "low")
    if policy in PARTIAL_REFERRER_POLICIES:
        return Outcome(
            REFERRER_HEADER, 5, max_points, "low", "referrer_policy.weak",
            "Referrer-Policy sends more referrer data than needed.",
            "Use a stricter policy such as strict-origin-when-cross-origin.",
        )
    return Outcome(
        REFERRER_HEADER, 0, max_points, "low", "referrer_policy.unsafe_url",
        "Referrer-Policy is unsafe-url.",
        "unsafe-url sends the full URL to other sites.",
    )


def _parse_permissions_policy(value: str) -> list[list[str]] | None:
    entries: list[list[str]] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        name, sep, rest = item.partition("=")
        name = name.strip().lower()
        rest = rest.strip()
        if not sep or not name:
            continue
        if rest == "*":
            entries.append(["*"])
            continue
        if rest.startswith("(") and rest.endswith(")"):
            inner = rest[1:-1].strip()
            if not inner:
                entries.append([])
            else:
                entries.append(
                    [token.strip("\"'").lower() for token in inner.split()]
                )
    return entries or None


def evaluate_permissions_policy(headers: dict[str, list[str]]) -> Outcome:
    """Score Permissions-Policy: 10 full, 5 partial, 0 zero."""
    max_points = 10
    value = _first(headers, PERMISSIONS_HEADER)
    if value is None:
        return Outcome(
            PERMISSIONS_HEADER, 0, max_points, "low", "permissions_policy.missing",
            "Permissions-Policy is missing.",
            "The browser does not limit features like camera and geolocation.",
        )
    entries = _parse_permissions_policy(value)
    if entries is None:
        return Outcome(
            PERMISSIONS_HEADER, 0, max_points, "low", "permissions_policy.unreadable",
            "Permissions-Policy is unreadable.",
            "No feature has a valid allowlist.",
        )
    restricts_feature = any(
        allow == [] or "self" in allow for allow in entries
    )
    has_wildcard = any("*" in allow for allow in entries)
    if restricts_feature and not has_wildcard:
        return Outcome(PERMISSIONS_HEADER, max_points, max_points, "low")
    return Outcome(
        PERMISSIONS_HEADER, 5, max_points, "low", "permissions_policy.weak",
        "Permissions-Policy is present but weak.",
        "It must restrict at least one feature with () or (self) and set no feature to *.",
    )


EVALUATORS = (
    evaluate_csp,
    evaluate_hsts,
    evaluate_framing,
    evaluate_xcto,
    evaluate_referrer_policy,
    evaluate_permissions_policy,
)


def classify(score: int) -> str:
    """Map a score to its class."""
    if score >= 70:
        return "good"
    if score >= 40:
        return "needs_review"
    return "weak"


def assess(headers) -> dict:
    """Score headers and return score, class and findings."""
    parsed = parse_headers(headers)
    outcomes = [evaluate(parsed) for evaluate in EVALUATORS]
    score = sum(outcome.points for outcome in outcomes)
    findings = [
        finding
        for outcome in outcomes
        if (finding := outcome.finding()) is not None
    ]
    return {"score": score, "class": classify(score), "findings": findings}
