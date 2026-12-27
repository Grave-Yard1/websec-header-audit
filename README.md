# websec-header-audit

A lightweight, **zero-dependency** Python CLI tool and library for auditing HTTP security headers, cookie hardening flags, CORS rules, and common information-disclosure banners.

Built for quick defensive checks, learning web security fundamentals, and CI quality gates.

> **Authorized use only:** Run live scans only against domains and services you own or have explicit permission to test.

## Features

- **Transport security:** Checks `Strict-Transport-Security` presence, `max-age`, and `includeSubDomains` (and flags plaintext HTTP targets).
- **Content Security Policy (CSP):** Parses directives and flags missing policies, multiple CSP headers, `'unsafe-inline'` (without nonce/hash), `'unsafe-eval'`, wildcard/`data:` script sources, and missing `object-src` / `frame-ancestors`.
- **Browser hardening headers:** Audits `X-Content-Type-Options`, `X-Frame-Options` (or CSP `frame-ancestors`), `Referrer-Policy`, and `Permissions-Policy`.
- **CORS misconfigurations:** Flags `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true` and overly broad wildcards.
- **Cookie hardening:** Inspects **all** `Set-Cookie` headers for `Secure`, `HttpOnly`, and `SameSite` flags.
- **Info disclosure:** Highlights `Server`, `X-Powered-By`, and ASP.NET version banners.
- **CI-friendly output:** Terminal text, JSON, and Markdown reports with a numeric score (0–100), letter grade (`A+`–`F`), and `--fail-under` exit code.
- **Offline mode:** Audit saved raw HTTP header dumps or JSON files without making network calls.

## Installation

No external packages required (Python 3.10+):

```bash
git clone https://github.com/Grave-Yard1/websec-header-audit.git
cd websec-header-audit
python3 -m unittest discover -s tests -v
```

Optional editable install:

```bash
pip install -e .
```

## Usage

### Scan a live URL (authorized target)

```bash
python3 -m websec_header_audit https://example.com
```

### Export JSON or Markdown

```bash
python3 -m websec_header_audit https://example.com --format markdown -o audit.md
python3 -m websec_header_audit https://example.com --format json --fail-under 75
```

### Audit saved headers offline

```bash
python3 -m websec_header_audit --headers-file response_headers.txt
```

`response_headers.txt` can be either a raw `curl -sI` dump or a JSON object mapping header names to values (or lists of values).

## Example Output

```text
Target : https://example.edu
HTTPS  : yes
Status : 200
Score  : 100/100 (Grade: A+)
--------------------------------------------------------------------
[PASS] [INFO    ] CK-002: Cookie 'session' has hardened attributes
         Detail: Secure=True, HttpOnly=True, SameSite=strict
[PASS] [INFO    ] CSP-000: Content-Security-Policy looks restrictive
         Detail: No obvious unsafe CSP script directives found.
[PASS] [INFO    ] HDR-001: X-Content-Type-Options set to nosniff
         Detail: MIME-type sniffing is disabled.
...
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- [ ] Batch scanning multiple URLs from a file
- [ ] SARIF output format for GitHub Code Scanning
- [ ] Origin reflection probe (safe read-only CORS check)
- [ ] Deeper CSP bypass gadget notes (e.g., JSONP/CDN domains)

## License

MIT — see [LICENSE](LICENSE).
