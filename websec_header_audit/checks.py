"""Checks for HTTP security headers, CSP, cookies, CORS, and caching."""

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

# common CDN/JSONP-heavy hosts that often weaken allowlist-based CSPs
BROAD_SCRIPT_HOSTS = (
    "googleapis.com",
    "cdnjs.cloudflare.com",
    "unpkg.com",
    "jsdelivr.net",
    "raw.githubusercontent.com",
)

SENSITIVE_COOKIE_RE = re.compile(r"(?:sess|session|auth|token|jwt|sid|csrf|login)", re.IGNORECASE)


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
    error: str = ""

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "target": self.target,
            "is_https": self.is_https,
            "status_code": self.status_code,
            "score": self.score,
            "grade": self.grade,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.error:
            data["error"] = self.error
        return data

    def summary(self) -> dict[str, int]:
        counts = {
            "pass": 0,
            "warn": 0,
            "fail": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        for f in self.findings:
            counts[f.status] = counts.get(f.status, 0) + 1
            if f.status != "pass":
                counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


def normalize_headers(raw_headers: Mapping[str, str | Iterable[str]]) -> dict[str, list[str]]:
    """Lowercase header names and keep multi-value headers like Set-Cookie / CSP."""
    normalized: dict[str, list[str]] = {}
    for key, value in raw_headers.items():
        lower = key.strip().lower()
        if not lower:
            continue
        if isinstance(value, str):
            values = [value.strip()]
        else:
            values = [str(v).strip() for v in value if str(v).strip()]
        if values:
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
        directives[parts[0].lower()] = [p.lower() for p in parts[1:]]
    return directives


def _has_nonce_or_hash(tokens: list[str]) -> bool:
    return any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in tokens)


def _match_broad_script_host(token: str) -> str | None:
    cleaned = token.removeprefix("https://").removeprefix("http://").split("/", 1)[0]
    cleaned = cleaned.split(":", 1)[0].lstrip("*.")
    for host in BROAD_SCRIPT_HOSTS:
        if cleaned == host or cleaned.endswith(f".{host}"):
            return token
    return None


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
                    detail="browsers ignore HSTS on plaintext http",
                    remediation="redirect to https and send HSTS only over https",
                )
            ]
        return [
            Finding(
                check_id="HSTS-002",
                title="Target does not use HTTPS",
                severity="high",
                status="fail",
                detail="plain http traffic can be intercepted or modified",
                remediation="force https and turn on HSTS",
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
                detail="clients can still try plain http first",
                remediation="add Strict-Transport-Security: max-age=31536000; includeSubDomains",
            )
        ]

    match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
    if not match:
        return [
            Finding(
                check_id="HSTS-004",
                title="Invalid HSTS header (missing max-age)",
                severity="high",
                status="fail",
                header="Strict-Transport-Security",
                detail=f"could not find max-age in '{hsts}'",
                remediation="set max-age to at least 15768000 (prefer 31536000)",
            )
        ]

    findings: list[Finding] = []
    max_age = int(match.group(1))
    if max_age < 15768000:
        findings.append(
            Finding(
                check_id="HSTS-005",
                title="HSTS max-age is shorter than recommended",
                severity="medium",
                status="warn",
                header="Strict-Transport-Security",
                detail=f"max-age={max_age} is under 6 months (15768000)",
                remediation="bump max-age to 31536000 (1 year)",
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
                detail="subdomains are not covered by this policy",
                remediation="add includeSubDomains once all subdomains serve https",
            )
        )

    return findings


def check_csp(headers: Mapping[str, list[str]]) -> list[Finding]:
    csp_values = headers.get("content-security-policy", [])
    report_only = headers.get("content-security-policy-report-only", [])
    findings: list[Finding] = []

    if report_only and not csp_values:
        findings.append(
            Finding(
                check_id="CSP-012",
                title="Only Content-Security-Policy-Report-Only is set",
                severity="medium",
                status="warn",
                header="Content-Security-Policy-Report-Only",
                detail="report-only mode logs violations but does not block anything",
                remediation="move the policy to Content-Security-Policy once testing looks clean",
            )
        )

    if not csp_values:
        findings.append(
            Finding(
                check_id="CSP-001",
                title="Missing Content-Security-Policy header",
                severity="high",
                status="fail",
                header="Content-Security-Policy",
                detail="no enforced CSP header found",
                remediation="add a strict CSP with default-src 'self', object-src 'none', base-uri 'self', frame-ancestors 'none'",
            )
        )
        return findings

    if len(csp_values) > 1:
        findings.append(
            Finding(
                check_id="CSP-002",
                title="Multiple Content-Security-Policy headers present",
                severity="low",
                status="warn",
                header="Content-Security-Policy",
                detail=f"found {len(csp_values)} CSP headers (browsers intersect all of them)",
                remediation="merge into one header if this wasn't intentional",
            )
        )

    # evaluate every CSP header instead of just the first one
    parsed_policies = [_parse_csp(raw) for raw in csp_values]
    seen_ids: set[tuple[str, str]] = set()

    def add_once(f: Finding) -> None:
        key = (f.check_id, f.detail)
        if key not in seen_ids:
            seen_ids.add(key)
            findings.append(f)

    # a directive is enforced if at least one intersected CSP restricts it
    any_has_script_or_default = any(("default-src" in d or "script-src" in d) for d in parsed_policies)
    any_has_object_restriction = any(
        ("object-src" in d or "'none'" in d.get("default-src", [])) for d in parsed_policies
    )
    any_has_frame_ancestors = any("frame-ancestors" in d for d in parsed_policies)
    any_has_base_uri = any("base-uri" in d for d in parsed_policies)

    if not any_has_script_or_default:
        add_once(
            Finding(
                check_id="CSP-003",
                title="CSP lacks default-src and script-src",
                severity="medium",
                status="fail",
                header="Content-Security-Policy",
                detail="no policy restricts script loading",
                remediation="add default-src 'self' and script-src",
            )
        )

    # check if *every* policy covering scripts leaves a gap (intersection semantics)
    script_policies: list[list[str]] = []
    for d in parsed_policies:
        if "script-src" in d:
            script_policies.append(d["script-src"])
        elif "default-src" in d:
            script_policies.append(d["default-src"])

    if script_policies:
        if all("'unsafe-inline'" in sp and not _has_nonce_or_hash(sp) for sp in script_policies):
            add_once(
                Finding(
                    check_id="CSP-004",
                    title="CSP allows 'unsafe-inline' scripts without nonce/hash",
                    severity="high",
                    status="fail",
                    header="Content-Security-Policy",
                    detail="inline scripts can run, which breaks most XSS protection from CSP",
                    remediation="drop 'unsafe-inline' and use nonces or sha256/384 hashes",
                )
            )
        if all("'unsafe-eval'" in sp for sp in script_policies):
            add_once(
                Finding(
                    check_id="CSP-005",
                    title="CSP allows 'unsafe-eval'",
                    severity="medium",
                    status="warn",
                    header="Content-Security-Policy",
                    detail="eval() / new Function() allowed in scripts",
                    remediation="remove 'unsafe-eval' if nothing actually needs it",
                )
            )
        if all(any(tok in {"*", "data:", "http:", "https:"} for tok in sp) for sp in script_policies):
            sample = " ".join(script_policies[0])
            add_once(
                Finding(
                    check_id="CSP-006",
                    title="CSP script-src uses wildcard or overly broad scheme",
                    severity="high",
                    status="fail",
                    header="Content-Security-Policy",
                    detail=f"broad script source found: {sample}",
                    remediation="limit script-src to explicit trusted origins or nonces/hashes",
                )
            )
        broad_hits: list[str] = []
        for sp in script_policies:
            if "'strict-dynamic'" in sp:
                broad_hits = []
                break
            for tok in sp:
                hit = _match_broad_script_host(tok)
                if hit and hit not in broad_hits:
                    broad_hits.append(hit)
        if broad_hits:
            add_once(
                Finding(
                    check_id="CSP-011",
                    title="CSP allowlists broad CDN/JSONP script host",
                    severity="low",
                    status="warn",
                    header="Content-Security-Policy",
                    detail=f"hosts like {', '.join(broad_hits)} can sometimes bypass allowlist CSPs without 'strict-dynamic'",
                    remediation="prefer nonce + 'strict-dynamic' or pin exact script URLs",
                )
            )

    for d in parsed_policies:
        obj_src = d.get("object-src", [])
        if any(tok in {"*", "data:", "http:", "https:"} for tok in obj_src):
            add_once(
                Finding(
                    check_id="CSP-010",
                    title="CSP object-src is overly permissive",
                    severity="medium",
                    status="warn",
                    header="Content-Security-Policy",
                    detail=f"object-src allows: {' '.join(obj_src)}",
                    remediation="set object-src 'none'",
                )
            )

    if not any_has_object_restriction:
        add_once(
            Finding(
                check_id="CSP-007",
                title="CSP missing object-src 'none'",
                severity="low",
                status="warn",
                header="Content-Security-Policy",
                detail="plugin/object embedding isn't blocked explicitly",
                remediation="add object-src 'none'",
            )
        )

    if not any_has_base_uri:
        add_once(
            Finding(
                check_id="CSP-009",
                title="CSP missing base-uri directive",
                severity="low",
                status="warn",
                header="Content-Security-Policy",
                detail="without base-uri, injected <base> tags can hijack relative script URLs",
                remediation="add base-uri 'self' or 'none'",
            )
        )

    if not any_has_frame_ancestors:
        add_once(
            Finding(
                check_id="CSP-008",
                title="CSP missing frame-ancestors directive",
                severity="low",
                status="warn",
                header="Content-Security-Policy",
                detail="clickjacking policy isn't declared in CSP",
                remediation="add frame-ancestors 'none' (or specific allowed origins)",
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
                detail="no obvious unsafe directives found across enforced CSP headers",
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
                detail="MIME sniffing disabled",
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
                detail=f"value: {xcto or '<missing>'}",
                remediation="add X-Content-Type-Options: nosniff",
            )
        )

    xfo = _first(headers, "x-frame-options")
    csp_values = headers.get("content-security-policy", [])
    has_frame_ancestors = any("frame-ancestors" in _parse_csp(v) for v in csp_values)
    if xfo and xfo.upper() in {"DENY", "SAMEORIGIN"}:
        findings.append(
            Finding(
                check_id="HDR-002",
                title="X-Frame-Options properly configured",
                severity="info",
                status="pass",
                header="X-Frame-Options",
                detail=f"value: {xfo.upper()}",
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
                detail="X-Frame-Options omitted, covered by frame-ancestors",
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
                detail="no X-Frame-Options or CSP frame-ancestors",
                remediation="add X-Frame-Options: DENY (or SAMEORIGIN) and frame-ancestors 'none'",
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
                detail="relies on browser default referrer behavior",
                remediation="add Referrer-Policy: strict-origin-when-cross-origin",
            )
        )
    elif ref_policy.lower() == "unsafe-url":
        findings.append(
            Finding(
                check_id="HDR-003",
                title="Weak Referrer-Policy (unsafe-url)",
                severity="medium",
                status="fail",
                header="Referrer-Policy",
                detail="full urls including query strings leak to third parties",
                remediation="use strict-origin-when-cross-origin or no-referrer",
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
                detail=f"value: {ref_policy}",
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
                detail=f"value: {ref_policy}",
                remediation="use a standard value like strict-origin-when-cross-origin",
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
                detail="browser features explicitly restricted",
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
                detail="camera, mic, geolocation etc. aren't locked down explicitly",
                remediation="add Permissions-Policy: geolocation=(), camera=(), microphone=()",
            )
        )

    coop = _first(headers, "cross-origin-opener-policy")
    if coop:
        findings.append(
            Finding(
                check_id="HDR-005",
                title="Cross-Origin-Opener-Policy configured",
                severity="info",
                status="pass",
                header="Cross-Origin-Opener-Policy",
                detail=f"value: {coop}",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-005",
                title="Missing Cross-Origin-Opener-Policy",
                severity="info",
                status="warn",
                header="Cross-Origin-Opener-Policy",
                detail="window context isn't isolated from cross-origin popups",
                remediation="consider Cross-Origin-Opener-Policy: same-origin",
            )
        )

    corp = _first(headers, "cross-origin-resource-policy")
    if corp:
        findings.append(
            Finding(
                check_id="HDR-006",
                title="Cross-Origin-Resource-Policy configured",
                severity="info",
                status="pass",
                header="Cross-Origin-Resource-Policy",
                detail=f"value: {corp}",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-006",
                title="Missing Cross-Origin-Resource-Policy",
                severity="info",
                status="warn",
                header="Cross-Origin-Resource-Policy",
                detail="resource doesn't declare cross-origin embedding rules",
                remediation="consider Cross-Origin-Resource-Policy: same-origin (or same-site)",
            )
        )

    return findings


def check_cors(headers: Mapping[str, list[str]]) -> list[Finding]:
    acao = _first(headers, "access-control-allow-origin")
    acac = _first(headers, "access-control-allow-credentials")
    if not acao:
        return []

    if acao == "*" and acac and acac.lower() == "true":
        return [
            Finding(
                check_id="CORS-001",
                title="CORS wildcard combined with Allow-Credentials",
                severity="critical",
                status="fail",
                header="Access-Control-Allow-Origin",
                detail="'*' with Access-Control-Allow-Credentials: true is a serious CORS misconfig",
                remediation="allow explicit origins only and never echo arbitrary Origin headers",
            )
        ]
    if acao == "*":
        return [
            Finding(
                check_id="CORS-002",
                title="Overly permissive CORS wildcard origin",
                severity="low",
                status="warn",
                header="Access-Control-Allow-Origin",
                detail="any origin can read unauthenticated responses",
                remediation="double-check this endpoint is meant to be public",
            )
        ]
    return [
        Finding(
            check_id="CORS-000",
            title="CORS restricted to explicit origin",
            severity="info",
            status="pass",
            header="Access-Control-Allow-Origin",
            detail=f"allowed origin: {acao}",
        )
    ]


def check_cors_probe(probe_results: Iterable[tuple[str, Mapping[str, list[str]]]]) -> list[Finding]:
    """Evaluate responses from read-only CORS reflection probes."""
    findings: list[Finding] = []
    for sent_origin, raw_headers in probe_results:
        headers = normalize_headers(raw_headers)
        acao = _first(headers, "access-control-allow-origin")
        acac = (_first(headers, "access-control-allow-credentials") or "").lower() == "true"
        if acao == sent_origin:
            if acac:
                findings.append(
                    Finding(
                        check_id="CORS-003",
                        title=f"Reflected Origin '{sent_origin}' with Allow-Credentials",
                        severity="critical",
                        status="fail",
                        header="Access-Control-Allow-Origin",
                        detail=f"server echoed Origin: {sent_origin} and set Allow-Credentials: true",
                        remediation="validate Origin against a strict allowlist before echoing it",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check_id="CORS-004",
                        title=f"Server reflects arbitrary Origin '{sent_origin}'",
                        severity="medium",
                        status="warn",
                        header="Access-Control-Allow-Origin",
                        detail=f"response echoed Origin: {sent_origin} (without credentials)",
                        remediation="only allow known origins instead of reflecting the request header",
                    )
                )
    return findings


def check_cookies(headers: Mapping[str, list[str]], is_https: bool) -> list[Finding]:
    raw_cookies = headers.get("set-cookie", [])
    if not raw_cookies:
        return []

    findings: list[Finding] = []
    sensitive_seen = False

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
                    detail=f"raw: {raw[:80]}",
                )
            )
            continue

        for name, morsel in cookie.items():
            if SENSITIVE_COOKIE_RE.search(name):
                sensitive_seen = True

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
                        remediation="set Secure, HttpOnly, and SameSite=Lax/Strict",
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

    if sensitive_seen:
        cache_ctrl = (_first(headers, "cache-control") or "").lower()
        if "no-store" not in cache_ctrl and "private" not in cache_ctrl:
            findings.append(
                Finding(
                    check_id="CACHE-001",
                    title="Response sets sensitive cookie without Cache-Control: no-store",
                    severity="low",
                    status="warn",
                    header="Cache-Control",
                    detail=f"Cache-Control: {cache_ctrl or '<missing>'}",
                    remediation="add Cache-Control: no-store on responses setting session/auth cookies",
                )
            )

    return findings


def check_info_disclosure(headers: Mapping[str, list[str]]) -> list[Finding]:
    findings: list[Finding] = []
    sensitive_headers = {
        "server": "server banner exposed",
        "x-powered-by": "backend framework/runtime disclosed",
        "x-aspnet-version": "ASP.NET version disclosed",
        "x-aspnetmvc-version": "ASP.NET MVC version disclosed",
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
                detail=f"{msg}: '{val}'",
                remediation=f"strip or shorten the {name} header",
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
    cors_probe_results: Iterable[tuple[str, Mapping[str, list[str]]]] | None = None,
) -> AuditReport:
    """Run all checks against response headers (and optional CORS probe responses)."""
    headers = normalize_headers(raw_headers)
    findings: list[Finding] = []
    findings.extend(check_hsts(headers, is_https=is_https))
    findings.extend(check_csp(headers))
    findings.extend(check_basic_headers(headers))
    findings.extend(check_cors(headers))
    if cors_probe_results:
        findings.extend(check_cors_probe(cors_probe_results))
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
