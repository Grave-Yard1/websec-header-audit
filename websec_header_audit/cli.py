"""Command-line interface for websec-header-audit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request

from websec_header_audit import __version__
from websec_header_audit.checks import audit_headers
from websec_header_audit.reporter import format_report


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_headers_file(path: Path) -> tuple[dict[str, list[str]], int | None]:
    """Load HTTP response headers from either a JSON file or raw HTTP header dump."""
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
) -> tuple[str, dict[str, list[str]], int]:
    """Fetch HTTP response headers from a target URL using the Python standard library."""
    parsed = urllib.parse.urlparse(url)
    if not parsed.scheme:
        url = f"https://{url}"
        parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")

    handlers = [] if follow_redirects else [_NoRedirectHandler()]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": user_agent}, method="GET")

    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.geturl(), _extract_headers(resp.headers), resp.status
    except urllib.error.HTTPError as err:
        return err.geturl(), _extract_headers(err.headers), err.code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="websec-header-audit",
        description="Audit HTTP security headers, cookie flags, and CORS configuration.",
    )
    parser.add_argument("target", nargs="?", help="Target URL (e.g., https://example.com)")
    parser.add_argument(
        "--headers-file",
        type=Path,
        help="Analyze saved HTTP headers (raw dump or JSON) instead of making a network request.",
    )
    parser.add_argument(
        "--assume-http",
        action="store_true",
        help="When using --headers-file, treat the target as HTTP instead of HTTPS.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument("-o", "--output", type=Path, help="Write report output to a file.")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout in seconds.")
    parser.add_argument("--no-follow", action="store_true", help="Do not follow HTTP redirects.")
    parser.add_argument(
        "--fail-under",
        type=int,
        default=None,
        help="Exit with code 2 if the security score is below this threshold (useful for CI).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target and not args.headers_file:
        parser.error("Provide a target URL or --headers-file.")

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
    else:
        try:
            final_url, headers, status_code = fetch_headers(
                args.target,
                timeout=args.timeout,
                follow_redirects=not args.no_follow,
            )
        except Exception as exc:
            print(f"Error fetching {args.target}: {exc}", file=sys.stderr)
            return 1
        target_label = final_url
        is_https = urllib.parse.urlparse(final_url).scheme == "https"

    report = audit_headers(target_label, headers, is_https=is_https, status_code=status_code)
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
