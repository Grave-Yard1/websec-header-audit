"""Unit tests for websec-header-audit."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from websec_header_audit.checks import audit_headers
from websec_header_audit.cli import main, parse_headers_file
from websec_header_audit.reporter import format_json, format_markdown, format_text


class TestWebSecHeaderAudit(unittest.TestCase):
    def test_strong_configuration_gets_a_plus(self) -> None:
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self'; object-src 'none'; "
                "base-uri 'self'; frame-ancestors 'none'"
            ),
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
            "Set-Cookie": ["session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict"],
        }
        report = audit_headers("https://example.edu", headers, is_https=True, status_code=200)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A+")
        self.assertEqual(report.summary()["fail"], 0)

    def test_missing_headers_produce_failures(self) -> None:
        report = audit_headers("https://weak.example", {}, is_https=True, status_code=200)
        ids = {f.check_id for f in report.findings if f.status == "fail"}
        self.assertIn("HSTS-003", ids)
        self.assertIn("CSP-001", ids)
        self.assertIn("HDR-001", ids)
        self.assertIn("HDR-002", ids)
        self.assertLess(report.score, 60)

    def test_weak_csp_and_cookies_flagged(self) -> None:
        headers = {
            "Strict-Transport-Security": "max-age=600",
            "Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'unsafe-eval' *",
            "X-Content-Type-Options": "nosniff",
            "Set-Cookie": [
                "sid=1; Path=/; HttpOnly",
                "pref=dark; Path=/; Secure; SameSite=Lax",
            ],
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
            "Server": "Apache/2.4.57",
            "X-Powered-By": "PHP/8.1.2",
        }
        report = audit_headers("https://legacy.example", headers, is_https=True)
        ids = {f.check_id for f in report.findings}
        self.assertIn("HSTS-005", ids)
        self.assertIn("CSP-004", ids)
        self.assertIn("CSP-005", ids)
        self.assertIn("CSP-006", ids)
        self.assertIn("CORS-001", ids)
        self.assertIn("CK-001", ids)
        self.assertIn("INFO-001", ids)
        self.assertEqual(report.grade, "F")

    def test_csp_nonce_allows_unsafe_inline_compat_token(self) -> None:
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        }
        report = audit_headers("https://modern.example", headers, is_https=True)
        ids = {f.check_id for f in report.findings}
        self.assertNotIn("CSP-004", ids)

    def test_http_target_warns_without_hsts_credit(self) -> None:
        report = audit_headers("http://plain.example", {}, is_https=False)
        ids = {f.check_id for f in report.findings}
        self.assertIn("HSTS-002", ids)

    def test_parse_raw_headers_file_and_formats(self) -> None:
        raw = "\n".join(
            [
                "HTTP/1.1 200 OK",
                "Strict-Transport-Security: max-age=31536000; includeSubDomains",
                "Set-Cookie: a=1; Secure; HttpOnly; SameSite=Lax",
                "Set-Cookie: b=2; Secure; HttpOnly; SameSite=Strict",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "headers.txt"
            p.write_text(raw, encoding="utf-8")
            parsed, status = parse_headers_file(p)
            self.assertEqual(status, 200)
            self.assertEqual(len(parsed["Set-Cookie"]), 2)

            report = audit_headers("https://sample.example", parsed, is_https=True, status_code=status)
            self.assertIn("Score", format_text(report))
            self.assertEqual(json.loads(format_json(report))["status_code"], 200)
            self.assertIn("| Status | Severity |", format_markdown(report))

    def test_cli_fail_under_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "headers.json"
            p.write_text(json.dumps({"Server": "nginx/1.24.0"}), encoding="utf-8")
            out = Path(tmp) / "report.json"
            code = main(["--headers-file", str(p), "--format", "json", "--output", str(out), "--fail-under", "80"])
            self.assertEqual(code, 2)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("findings", payload)


if __name__ == "__main__":
    unittest.main()
