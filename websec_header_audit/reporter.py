"""Report formatters for terminal text, JSON, and Markdown."""

from __future__ import annotations

import json
from websec_header_audit.checks import AuditReport

STATUS_BADGE = {
    "pass": "PASS",
    "warn": "WARN",
    "fail": "FAIL",
}


def format_text(report: AuditReport) -> str:
    lines = [
        f"Target : {report.target}",
        f"HTTPS  : {'yes' if report.is_https else 'no'}",
        f"Status : {report.status_code if report.status_code is not None else 'n/a'}",
        f"Score  : {report.score}/100 (Grade: {report.grade})",
        "-" * 68,
    ]
    for f in report.findings:
        badge = STATUS_BADGE.get(f.status, f.status.upper())
        sev = f.severity.upper()
        lines.append(f"[{badge}] [{sev:8}] {f.check_id}: {f.title}")
        if f.detail:
            lines.append(f"         Detail: {f.detail}")
        if f.remediation and f.status != "pass":
            lines.append(f"         Fix   : {f.remediation}")

    s = report.summary()
    lines.append("-" * 68)
    lines.append(
        f"Summary: {s['pass']} passed, {s['warn']} warnings, {s['fail']} failed "
        f"(critical={s['critical']}, high={s['high']}, medium={s['medium']}, low={s['low']})"
    )
    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_markdown(report: AuditReport) -> str:
    lines = [
        f"# Security Header Audit: `{report.target}`",
        "",
        f"- **HTTPS:** {'Yes' if report.is_https else 'No'}",
        f"- **HTTP Status:** {report.status_code if report.status_code is not None else 'n/a'}",
        f"- **Score:** **{report.score}/100** (Grade: **{report.grade}**)",
        "",
        "| Status | Severity | ID | Check | Details |",
        "| --- | --- | --- | --- | --- |",
    ]
    for f in report.findings:
        detail = f.detail.replace("|", "\\|")
        title = f.title.replace("|", "\\|")
        lines.append(f"| {f.status.upper()} | {f.severity.upper()} | `{f.check_id}` | {title} | {detail} |")

    remediations = [f for f in report.findings if f.status != "pass" and f.remediation]
    if remediations:
        lines.extend(["", "## Recommended Remediations", ""])
        for f in remediations:
            lines.append(f"- **`{f.check_id}` ({f.severity.upper()})** — {f.remediation}")
    return "\n".join(lines)


def format_report(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_markdown(report)
    return format_text(report)
