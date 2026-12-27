"""CLI for websec-header-audit."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request

from websec_header_audit import __version__
from websec_header_audit.checks import AuditReport, audit_headers
from websec_header_audit.reporter import format_batch, format_report

PROBE_ORIGINS = ("https://evil.example", "null")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_headers_file(path: Path) -> tuple[dict[str, list[str]], int | None]:
    """Load HTTP headers from JSON or a raw header dump."""
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return {}, None

    if text.startswith("{"):
        data = json.loads(text)
        headers: dict[str, list[str]] = {}
        for k, v in data.items():
            if isinstance(v, list):
                headers[str(k)] = [str(item) for item in v]
            else:
                headers[str(k)] = [str(v)]
        return headers, None

    headers = {}
    status_code: int | None = None
    for idx, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        if idx == 0 and line.upper().startswith("HTTP/"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers.setdefault(name.strip(), []).append(value.strip())
    return headers, status_code


def parse_targets_file(path: Path) -> list[str]:
    targets: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        targets.append(item)
    return targets


def _extract_headers(msg) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    for key in set(msg.keys()):
        headers[key] = msg.get_all(key) or []
    return headers


def fetch_headers(
    url: str,
    *,
    timeout: float = 10.0,
    follow_redirects: bool = True,
    user_agent: str = f"websec-header-audit/{__version__}",
    extra_headers: dict[str, str] | None = None,
) -> tuple[str, dict[str, list[str]], int]:
    """Fetch HTTP response headers using stdlib urllib."""
    parsed = urllib.parse.urlparse(url)
    if not parsed.scheme:
        url = f"https://{url}"
        parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")

    handlers = [] if follow_redirects else [_NoRedirectHandler()]
    opener = urllib.request.build_opener(*handlers)
    req_headers = {"User-Agent": user_agent}
    if extra_headers:
        req_headers.update(extra_headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")

    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.geturl(), _extract_headers(resp.headers), resp.status
    except urllib.error.HTTPError as err:
        return err.geturl(), _extract_headers(err.headers), err.code


def probe_cors_origins(
    url: str,
    *,
    timeout: float = 10.0,
    follow_redirects: bool = True,
) -> list[tuple[str, dict[str, list[str]]]]:
    """Send harmless GET requests with test Origin headers to spot reflection bugs."""
    results: list[tuple[str, dict[str, list[str]]]] = []
    for origin in PROBE_ORIGINS:
        try:
            _, hdrs, _ = fetch_headers(
                url,
                timeout=timeout,
                follow_redirects=follow_redirects,
                extra_headers={"Origin": origin},
            )
            results.append((origin, hdrs))
        except Exception:
            continue
    return results


def _audit_live_target(
    target: str,
    *,
    timeout: float,
    follow_redirects: bool,
    probe_cors: bool,
) -> AuditReport:
    try:
        final_url, headers, status_code = fetch_headers(
            target,
            timeout=timeout,
            follow_redirects=follow_redirects,
        )
        cors_results = None
        if probe_cors:
            cors_results = probe_cors_origins(final_url, timeout=timeout, follow_redirects=follow_redirects)
        is_https = urllib.parse.urlparse(final_url).scheme == "https"
        return audit_headers(
            final_url,
            headers,
            is_https=is_https,
            status_code=status_code,
            cors_probe_results=cors_results,
        )
    except Exception as exc:
        is_https = target.lower().startswith("https://")
        return AuditReport(target=target, is_https=is_https, status_code=None, score=0, grade="F", error=str(exc))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="websec-header-audit",
        description="Audit HTTP security headers, CSP, cookies, and CORS.",
    )
    parser.add_argument("target", nargs="?", help="Target URL (e.g., https://example.com)")
    parser.add_argument(
        "--file",
        dest="targets_file",
        type=Path,
        help="File with one target URL per line for batch scanning.",
    )
    parser.add_argument("--workers", type=int, default=8, help="Concurrent workers for --file mode (default: 8).")
    parser.add_argument(
        "--headers-file",
        type=Path,
        help="Scan saved HTTP headers (raw dump or JSON) offline.",
    )
    parser.add_argument(
        "--assume-http",
        action="store_true",
        help="Treat --headers-file input as HTTP instead of HTTPS.",
    )
    parser.add_argument(
        "--probe-cors",
        action="store_true",
        help="Send read-only test Origin headers to check for CORS reflection.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "markdown", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument("-o", "--output", type=Path, help="Write report output to a file.")
    parser.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds.")
    parser.add_argument("--no-follow", action="store_true", help="Do not follow redirects.")
    parser.add_argument(
        "--fail-under",
        type=int,
        default=None,
        help="Exit 2 if any target scores below this threshold.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target and not args.headers_file and not args.targets_file:
        parser.error("Provide a target URL, --file, or --headers-file.")

    if args.targets_file:
        if not args.targets_file.exists():
            print(f"Error: file not found: {args.targets_file}", file=sys.stderr)
            return 1
        targets = parse_targets_file(args.targets_file)
        if not targets:
            print("Error: no targets found in file.", file=sys.stderr)
            return 1

        workers = max(1, min(args.workers, len(targets)))
        reports_by_idx: dict[int, AuditReport] = {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(
                    _audit_live_target,
                    url,
                    timeout=args.timeout,
                    follow_redirects=not args.no_follow,
                    probe_cors=args.probe_cors,
                ): idx
                for idx, url in enumerate(targets)
            }
            for fut in as_completed(futures):
                reports_by_idx[futures[fut]] = fut.result()

        reports = [reports_by_idx[i] for i in range(len(targets))]
        rendered = format_batch(reports, args.format)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)

        if args.fail_under is not None and any(r.score < args.fail_under for r in reports):
            return 2
        return 0

    if args.headers_file:
        if not args.headers_file.exists():
            print(f"Error: file not found: {args.headers_file}", file=sys.stderr)
            return 1
        try:
            headers, status_code = parse_headers_file(args.headers_file)
        except Exception as exc:
            print(f"Error reading headers file: {exc}", file=sys.stderr)
            return 1
        target_label = args.target or str(args.headers_file)
        is_https = not args.assume_http
        if args.target and args.target.lower().startswith("http://"):
            is_https = False
        report = audit_headers(target_label, headers, is_https=is_https, status_code=status_code)
    else:
        report = _audit_live_target(
            args.target,
            timeout=args.timeout,
            follow_redirects=not args.no_follow,
            probe_cors=args.probe_cors,
        )
        if report.error:
            print(f"Error fetching {args.target}: {report.error}", file=sys.stderr)
            return 1

    rendered = format_report(report, args.format)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_under is not None and report.score < args.fail_under:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
