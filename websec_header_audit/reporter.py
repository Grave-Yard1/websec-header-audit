"""Report formatters: text, json, markdown, and sarif 2.1.0."""

from __future__ import annotations

import json
from typing import Sequence

from websec_header_audit import __version__
from websec_header_audit.checks import AuditReport

STATUS_BADGE = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def format_text(report: AuditReport) -> str:
    if report.error:
        return f"Target : {report.target}\nError  : {report.error}"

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
    if report.error:
        return f"# Security Header Audit: `{report.target}`\n\nError: `{report.error}`"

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
        lines.extend(["", "## Fixes", ""])
        for f in remediations:
            lines.append(f"- **`{f.check_id}` ({f.severity.upper()})**: {f.remediation}")
    return "\n".join(lines)


def format_sarif(reports: Sequence[AuditReport]) -> str:
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for report in reports:
        for f in report.findings:
            if f.status == "pass":
                continue
            if f.check_id not in rules_by_id:
                rule: dict[str, object] = {
                    "id": f.check_id,
                    "shortDescription": {"text": f.title},
                    "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "note")},
                }
                if f.remediation:
                    rule["help"] = {"text": f.remediation}
                rules_by_id[f.check_id] = rule

            msg = f.title if not f.detail else f"{f.title} ({f.detail})"
            results.append(
                {
                    "ruleId": f.check_id,
                    "level": SARIF_LEVEL.get(f.severity, "note"),
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": report.target},
                            }
                        }
                    ],
                }
            )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "websec-header-audit",
                        "version": __version__,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_report(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_markdown(report)
    if fmt == "sarif":
        return format_sarif([report])
    return format_text(report)


def format_batch(reports: Sequence[AuditReport], fmt: str) -> str:
    if fmt == "json":
        return json.dumps([r.to_dict() for r in reports], indent=2)
    if fmt == "sarif":
        return format_sarif(reports)
    if fmt == "markdown":
        return "\n\n---\n\n".join(format_markdown(r) for r in reports)
    return "\n\n".join(format_text(r) for r in reports)
