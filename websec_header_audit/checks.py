"""Security header, cookie flag, CORS, and information-disclosure checks."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from http.cookies import SimpleCookie
import re
from typing import Iterable, Mapping

SEVERITY_PENALTY = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    severity: str
    status: str  # "pass" | "warn" | "fail"
    detail: str
    remediation: str = ""
    header: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class AuditReport:
    target: str
    is_https: bool
    status_code: int | None
    score: int
    grade: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "target": self.target,
            "is_https": self.is_https,
            "status_code": self.status_code,
            "score": self.score,
            "grade": self.grade,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }

    def summary(self) -> dict[str, int]:
        counts = {"pass": 0, "warn": 0, "fail": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            counts[f.status] = counts.get(f.status, 0) + 1
            if f.status != "pass":
                counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


def normalize_headers(raw_headers: Mapping[str, str | Iterable[str]]) -> dict[str, list[str]]:
    """Normalize HTTP header names to lowercase while preserving multi-value headers."""
    normalized: dict[str, list[str]] = {}
    for key, value in raw_headers.items():
        lower = key.strip().lower()
        if not lower:
            continue
        if isinstance(value, str):
            values = [value.strip()]
        else:
            values = [str(v).strip() for v in value if str(v).strip()]
        if not values:
            continue
        normalized.setdefault(lower, []).extend(values)
    return normalized


def _first(headers: Mapping[str, list[str]], name: str) -> str | None:
    vals = headers.get(name.lower())
    return vals[0] if vals else None


def _parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for chunk in value.split(";"):
        parts = chunk.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        directives[name] = [p.lower() for p in parts[1:]]
    return directives


def check_hsts(headers: Mapping[str, list[str]], is_https: bool) -> list[Finding]:
    hsts = _first(headers, "strict-transport-security")
    if not is_https:
        if hsts:
            return [
                Finding(
                    check_id="HSTS-001",
                    title="HSTS served over HTTP",
                    severity="info",
                    status="warn",
                    header="Strict-Transport-Security",
                    detail="Browsers ignore HSTS headers delivered over plaintext HTTP.",
                    remediation="Serve the site over HTTPS and send Strict-Transport-Security only on HTTPS responses.",
                )
            ]
        return [
            Finding(
                check_id="HSTS-002",
                title="Target does not use HTTPS",
                severity="high",
                status="fail",
                detail="Plaintext HTTP exposes traffic to interception and tampering.",
                remediation="Redirect all HTTP traffic to HTTPS and enable HSTS.",
            )
        ]

    if not hsts:
        return [
            Finding(
                check_id="HSTS-003",
                title="Missing Strict-Transport-Security header",
                severity="high",
                status="fail",
                header="Strict-Transport-Security",
                detail="Without HSTS, clients may still attempt downgraded HTTP connections.",
                remediation="Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            )
        ]

    findings: list[Finding] = []
    match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
    if not match:
        return [
            Finding(
                check_id="HSTS-004",
                title="Invalid HSTS header (missing max-age)",
                severity="high",
                status="fail",
                header="Strict-Transport-Security",
                detail=f"Header value '{hsts}' does not contain a valid max-age directive.",
                remediation="Set max-age to at least 15768000 (6 months), ideally 31536000 (1 year).",
            )
        ]

    max_age = int(match.group(1))
    if max_age < 15768000:
        findings.append(
            Finding(
                check_id="HSTS-005",
                title="HSTS max-age is shorter than recommended",
                severity="medium",
                status="warn",
                header="Strict-Transport-Security",
                detail=f"max-age={max_age} seconds is less than 6 months (15768000).",
                remediation="Increase max-age to at least 31536000 (1 year).",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HSTS-000",
                title="HSTS enabled with strong max-age",
                severity="info",
                status="pass",
                header="Strict-Transport-Security",
                detail=f"max-age={max_age}",
            )
        )

    if "includesubdomains" not in hsts.lower():
        findings.append(
            Finding(
                check_id="HSTS-006",
                title="HSTS missing includeSubDomains",
                severity="low",
                status="warn",
                header="Strict-Transport-Security",
                detail="Subdomains are not protected by the HSTS policy.",
                remediation="Add includeSubDomains if all subdomains support HTTPS.",
            )
        )

    return findings


def check_csp(headers: Mapping[str, list[str]]) -> list[Finding]:
    csp_values = headers.get("content-security-policy")
    if not csp_values:
        return [
            Finding(
                check_id="CSP-001",
                title="Missing Content-Security-Policy header",
                severity="high",
                status="fail",
                header="Content-Security-Policy",
                detail="No CSP header found; XSS and data-injection impact is harder to contain.",
                remediation="Define a restrictive CSP starting with default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'.",
            )
        ]

    findings: list[Finding] = []
    directives = _parse_csp(csp_values[0])

    if len(csp_values) > 1:
        findings.append(
            Finding(
                check_id="CSP-002",
                title="Multiple Content-Security-Policy headers present",
                severity="low",
                status="warn",
                header="Content-Security-Policy",
                detail=f"Found {len(csp_values)} CSP headers; browsers intersect them, which can cause confusing behavior.",
                remediation="Consolidate into a single intentional Content-Security-Policy header when possible.",
            )
        )

    script_src = directives.get("script-src", directives.get("default-src", []))
    if not directives.get("default-src") and not directives.get("script-src"):
        findings.append(
            Finding(
                check_id="CSP-003",
                title="CSP lacks default-src and script-src",
                severity="medium",
                status="fail",
                header="Content-Security-Policy",
                detail="Script loading is not restricted by either script-src or default-src.",
                remediation="Add default-src 'self' and an explicit script-src directive.",
            )
        )

    if "'unsafe-inline'" in script_src and not any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in script_src):
        findings.append(
            Finding(
                check_id="CSP-004",
                title="CSP allows 'unsafe-inline' scripts without nonce/hash",
                severity="high",
                status="fail",
                header="Content-Security-Policy",
                detail="Inline scripts remain executable, greatly weakening XSS protection.",
                remediation="Remove 'unsafe-inline' and migrate to nonces or SHA-256/384/512 hashes.",
            )
        )

    if "'unsafe-eval'" in script_src:
        findings.append(
            Finding(
                check_id="CSP-005",
                title="CSP allows 'unsafe-eval'",
                severity="medium",
                status="warn",
                header="Content-Security-Policy",
                detail="Dynamic code evaluation (eval, new Function) is permitted.",
                remediation="Remove 'unsafe-eval' unless strictly required by a vetted dependency.",
            )
        )

    if "*" in script_src or "data:" in script_src:
        findings.append(
            Finding(
                check_id="CSP-006",
                title="CSP script-src uses wildcard or data: scheme",
                severity="high",
                status="fail",
                header="Content-Security-Policy",
                detail=f"Permissive script source detected: {' '.join(script_src)}",
                remediation="Restrict script-src to explicit trusted origins, nonces, or hashes.",
            )
        )

    if "object-src" not in directives and "'none'" not in directives.get("default-src", []):
        findings.append(
            Finding(
                check_id="CSP-007",
                title="CSP missing object-src 'none'",
                severity="low",
                status="warn",
                header="Content-Security-Policy",
                detail="Plugin/object embedding is not explicitly disabled.",
                remediation="Add object-src 'none' to the CSP.",
            )
        )

    if "frame-ancestors" not in directives:
        findings.append(
            Finding(
                check_id="CSP-008",
                title="CSP missing frame-ancestors directive",
                severity="low",
                status="warn",
                header="Content-Security-Policy",
                detail="Clickjacking protection is not declared in CSP (prefer frame-ancestors over X-Frame-Options alone).",
                remediation="Add frame-ancestors 'none' (or explicit allowed origins).",
            )
        )

    if not any(f.status != "pass" for f in findings):
        findings.append(
            Finding(
                check_id="CSP-000",
                title="Content-Security-Policy looks restrictive",
                severity="info",
                status="pass",
                header="Content-Security-Policy",
                detail="No obvious unsafe CSP script directives found.",
            )
        )

    return findings


def check_basic_headers(headers: Mapping[str, list[str]]) -> list[Finding]:
    findings: list[Finding] = []

    xcto = _first(headers, "x-content-type-options")
    if xcto and xcto.lower() == "nosniff":
        findings.append(
            Finding(
                check_id="HDR-001",
                title="X-Content-Type-Options set to nosniff",
                severity="info",
                status="pass",
                header="X-Content-Type-Options",
                detail="MIME-type sniffing is disabled.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-001",
                title="Missing or invalid X-Content-Type-Options header",
                severity="medium",
                status="fail",
                header="X-Content-Type-Options",
                detail=f"Current value: {xcto or '<missing>'}",
                remediation="Add: X-Content-Type-Options: nosniff",
            )
        )

    xfo = _first(headers, "x-frame-options")
    csp = _first(headers, "content-security-policy") or ""
    has_frame_ancestors = "frame-ancestors" in _parse_csp(csp)
    if xfo and xfo.upper() in {"DENY", "SAMEORIGIN"}:
        findings.append(
            Finding(
                check_id="HDR-002",
                title="X-Frame-Options properly configured",
                severity="info",
                status="pass",
                header="X-Frame-Options",
                detail=f"Value: {xfo.upper()}",
            )
        )
    elif has_frame_ancestors:
        findings.append(
            Finding(
                check_id="HDR-002",
                title="Clickjacking protected via CSP frame-ancestors",
                severity="info",
                status="pass",
                header="Content-Security-Policy",
                detail="X-Frame-Options is omitted, but CSP frame-ancestors is set.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-002",
                title="Missing clickjacking protection",
                severity="medium",
                status="fail",
                header="X-Frame-Options",
                detail="Neither X-Frame-Options (DENY/SAMEORIGIN) nor CSP frame-ancestors is configured.",
                remediation="Add X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.",
            )
        )

    ref_policy = _first(headers, "referrer-policy")
    safe_ref_policies = {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
    if not ref_policy:
        findings.append(
            Finding(
                check_id="HDR-003",
                title="Missing Referrer-Policy header",
                severity="low",
                status="warn",
                header="Referrer-Policy",
                detail="Referrer leakage relies on browser defaults.",
                remediation="Add: Referrer-Policy: strict-origin-when-cross-origin",
            )
        )
    elif ref_policy.lower() in {"unsafe-url"}:
        findings.append(
            Finding(
                check_id="HDR-003",
                title="Weak Referrer-Policy (unsafe-url)",
                severity="medium",
                status="fail",
                header="Referrer-Policy",
                detail="Full URLs (including paths and query strings) are leaked to third-party origins.",
                remediation="Use strict-origin-when-cross-origin or no-referrer.",
            )
        )
    elif ref_policy.lower() in safe_ref_policies:
        findings.append(
            Finding(
                check_id="HDR-003",
                title="Referrer-Policy configured",
                severity="info",
                status="pass",
                header="Referrer-Policy",
                detail=f"Value: {ref_policy}",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-003",
                title="Unrecognized Referrer-Policy value",
                severity="low",
                status="warn",
                header="Referrer-Policy",
                detail=f"Value: {ref_policy}",
                remediation="Use a standard policy such as strict-origin-when-cross-origin.",
            )
        )

    perm_policy = _first(headers, "permissions-policy")
    if perm_policy:
        findings.append(
            Finding(
                check_id="HDR-004",
                title="Permissions-Policy header present",
                severity="info",
                status="pass",
                header="Permissions-Policy",
                detail="Browser feature restrictions are explicitly declared.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-004",
                title="Missing Permissions-Policy header",
                severity="low",
                status="warn",
                header="Permissions-Policy",
                detail="Powerful browser features (camera, microphone, geolocation) are not explicitly restricted.",
                remediation="Add a minimal policy, e.g. Permissions-Policy: geolocation=(), camera=(), microphone=()",
            )
        )

    return findings


def check_cors(headers: Mapping[str, list[str]]) -> list[Finding]:
    acao = _first(headers, "access-control-allow-origin")
    acac = _first(headers, "access-control-allow-credentials")
    if not acao:
        return []

    findings: list[Finding] = []
    if acao == "*" and acac and acac.lower() == "true":
        findings.append(
            Finding(
                check_id="CORS-001",
                title="CORS wildcard combined with Allow-Credentials",
                severity="critical",
                status="fail",
                header="Access-Control-Allow-Origin",
                detail="Combining '*' with Access-Control-Allow-Credentials: true indicates a severe CORS misconfiguration risk.",
                remediation="Allow only explicit trusted origins and never reflect arbitrary Origin headers.",
            )
        )
    elif acao == "*":
        findings.append(
            Finding(
                check_id="CORS-002",
                title="Overly permissive CORS wildcard origin",
                severity="low",
                status="warn",
                header="Access-Control-Allow-Origin",
                detail="Any website can read unauthenticated responses from this endpoint.",
                remediation="Confirm this endpoint is intentionally public; otherwise restrict to specific origins.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="CORS-000",
                title="CORS restricted to explicit origin",
                severity="info",
                status="pass",
                header="Access-Control-Allow-Origin",
                detail=f"Allowed origin: {acao}",
            )
        )
    return findings


def check_cookies(headers: Mapping[str, list[str]], is_https: bool) -> list[Finding]:
    raw_cookies = headers.get("set-cookie", [])
    if not raw_cookies:
        return []

    findings: list[Finding] = []
    for raw in raw_cookies:
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            findings.append(
                Finding(
                    check_id="CK-000",
                    title="Unable to parse Set-Cookie header",
                    severity="low",
                    status="warn",
                    header="Set-Cookie",
                    detail=f"Raw header: {raw[:80]}",
                )
            )
            continue

        for name, morsel in cookie.items():
            lower_raw = raw.lower()
            has_secure = bool(morsel["secure"]) or re.search(r";\s*secure\b", lower_raw) is not None
            has_httponly = bool(morsel["httponly"]) or re.search(r";\s*httponly\b", lower_raw) is not None
            samesite = (morsel["samesite"] or "").strip().lower()

            issues: list[str] = []
            if is_https and not has_secure:
                issues.append("missing Secure")
            if not has_httponly:
                issues.append("missing HttpOnly")
            if not samesite:
                issues.append("missing SameSite")
            elif samesite == "none" and not has_secure:
                issues.append("SameSite=None without Secure")

            if issues:
                sev = "high" if (is_https and not has_secure) or (samesite == "none" and not has_secure) else "medium"
                findings.append(
                    Finding(
                        check_id="CK-001",
                        title=f"Cookie '{name}' lacks hardening attributes",
                        severity=sev,
                        status="fail" if sev == "high" else "warn",
                        header="Set-Cookie",
                        detail=", ".join(issues),
                        remediation="Set Secure, HttpOnly, and SameSite=Lax (or Strict) on session and sensitive cookies.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check_id="CK-002",
                        title=f"Cookie '{name}' has hardened attributes",
                        severity="info",
                        status="pass",
                        header="Set-Cookie",
                        detail=f"Secure={has_secure}, HttpOnly={has_httponly}, SameSite={samesite}",
                    )
                )
    return findings


def check_info_disclosure(headers: Mapping[str, list[str]]) -> list[Finding]:
    findings: list[Finding] = []
    sensitive_headers = {
        "server": "Web server software/version banner exposed.",
        "x-powered-by": "Backend runtime/framework disclosed.",
        "x-aspnet-version": "ASP.NET version disclosed.",
        "x-aspnetmvc-version": "ASP.NET MVC version disclosed.",
    }
    for name, msg in sensitive_headers.items():
        val = _first(headers, name)
        if not val:
            continue
        has_version = re.search(r"\d+\.\d+", val) is not None
        findings.append(
            Finding(
                check_id="INFO-001",
                title=f"Information disclosure via {name}",
                severity="low" if has_version else "info",
                status="warn",
                header=name,
                detail=f"{msg} Value: '{val}'",
                remediation=f"Suppress or minimize the {name} response header.",
            )
        )
    return findings


def calculate_score(findings: Iterable[Finding]) -> tuple[int, str]:
    score = 100
    for f in findings:
        if f.status != "pass":
            score -= SEVERITY_PENALTY.get(f.severity, 0)
    score = max(0, min(100, score))

    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def audit_headers(
    target: str,
    raw_headers: Mapping[str, str | Iterable[str]],
    *,
    is_https: bool = True,
    status_code: int | None = None,
) -> AuditReport:
    """Run all security checks against a set of HTTP response headers."""
    headers = normalize_headers(raw_headers)
    findings: list[Finding] = []
    findings.extend(check_hsts(headers, is_https=is_https))
    findings.extend(check_csp(headers))
    findings.extend(check_basic_headers(headers))
    findings.extend(check_cors(headers))
    findings.extend(check_cookies(headers, is_https=is_https))
    findings.extend(check_info_disclosure(headers))

    findings.sort(key=lambda f: (f.status == "pass", SEVERITY_ORDER.get(f.severity, 9), f.check_id))
    score, grade = calculate_score(findings)
    return AuditReport(
        target=target,
        is_https=is_https,
        status_code=status_code,
        score=score,
        grade=grade,
        findings=findings,
    )
