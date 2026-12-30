# websec-header-audit

![CI](https://github.com/Grave-Yard1/websec-header-audit/actions/workflows/ci.yml/badge.svg)

small zero-dependency python cli for checking http security headers, csp rules, cookies, and cors configs.

mostly built it so i can run quick defensive checks from the terminal or in ci without pulling in a bunch of packages.

> only run live scans against sites you own or have permission to test

## what it checks

- HSTS presence, `max-age`, and `includeSubDomains` (flags plain http too)
- CSP parsing across **all** `Content-Security-Policy` headers (since browsers intersect them), plus `Report-Only`, missing `base-uri`, `object-src`, `frame-ancestors`, `'unsafe-inline'`, `'unsafe-eval'`, wildcards, and broad CDN/JSONP script hosts when `'strict-dynamic'` isn't set
- `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, and `CORP`
- cookie hardening (`Secure`, `HttpOnly`, `SameSite`) across every `Set-Cookie` header, plus `Cache-Control: no-store` if auth/session cookies show up
- CORS wildcard checks and optional read-only origin reflection probes (`--probe-cors`)
- version leaks via `Server`, `X-Powered-By`, etc.
- output formats: `text`, `json`, `markdown`, and `sarif` (2.1.0)
- batch mode with threads (`--file urls.txt --workers 8`) and offline mode (`--headers-file`)

## quick start

python 3.10+, no pip deps needed:

```bash
git clone https://github.com/Grave-Yard1/websec-header-audit.git
cd websec-header-audit
python3 -m unittest discover -s tests -v
```

optional editable install:

```bash
pip install -e .
```

## usage

```bash
# single url
python3 -m websec_header_audit https://example.com

# include read-only cors reflection probe (tests evil.example and null origin)
python3 -m websec_header_audit https://example.com --probe-cors

# scan a list of urls concurrently
python3 -m websec_header_audit --file urls.txt --workers 8 --format json -o results.json

# sarif output for github code scanning + ci score gate
python3 -m websec_header_audit https://example.com --format sarif -o audit.sarif --fail-under 75

# offline mode (raw curl -sI dump or json)
python3 -m websec_header_audit --headers-file response_headers.txt
```

## sample output

```text
Target : sample_hdrs.txt
HTTPS  : yes
Status : 200
Score  : 26/100 (Grade: F)
--------------------------------------------------------------------
[FAIL] [HIGH    ] CK-001: Cookie 'session' lacks hardening attributes
         Detail: missing Secure, missing SameSite
         Fix   : set Secure, HttpOnly, and SameSite=Lax/Strict
[FAIL] [HIGH    ] CSP-004: CSP allows 'unsafe-inline' scripts without nonce/hash
[FAIL] [HIGH    ] HSTS-003: Missing Strict-Transport-Security header
[FAIL] [MEDIUM  ] HDR-002: Missing clickjacking protection
[WARN] [LOW     ] INFO-001: Information disclosure via server
         Detail: server banner exposed: 'nginx/1.24.0'
[PASS] [INFO    ] HDR-001: X-Content-Type-Options set to nosniff
--------------------------------------------------------------------
Summary: 1 passed, 9 warnings, 4 failed (critical=0, high=3, medium=1, low=7)
```

## tests

```bash
python3 -m unittest discover -s tests -v
```

## license

MIT - see [LICENSE](LICENSE)
