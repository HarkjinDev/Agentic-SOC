"""Read-only first-run smoke test; uses only Python's standard library.

Examples:
    python3 scripts/check_install.py --expect-empty
    python3 scripts/check_install.py --url http://127.0.0.1:8001 --expect-empty

Use --expect-empty ONLY before creating your first case.
Never prints or reads API keys, admin tokens, or database contents.
"""
from __future__ import annotations

import argparse
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from urllib.parse import urlsplit

EXPECTED_SAMPLES = {
    'portfolio-identity-001', 'portfolio-exfil-002', 'portfolio-auth-003',
}


def fetch_json(url: str) -> object:
    try:
        with urlopen(Request(url, headers={'Accept': 'application/json'}), timeout=8) as response:
            return json.load(response)
    except (URLError, HTTPError, ValueError, TimeoutError) as exc:
        raise RuntimeError(f'Cannot read local API endpoint {url}: {type(exc).__name__}') from exc


def check_install(base_url: str, expect_empty: bool = False) -> dict:
    base = base_url.rstrip('/')
    # Intentionally limit this offline verification script to loopback services.
    target = urlsplit(base)
    if (target.scheme != 'http' or target.hostname not in ('127.0.0.1', 'localhost')
            or target.port is None or target.username is not None
            or target.password is not None or target.path or target.query or target.fragment):
        raise ValueError('Only http://127.0.0.1:PORT or http://localhost:PORT is accepted')
    health = fetch_json(base + '/api/health')
    cases = fetch_json(base + '/api/cases')
    samples = fetch_json(base + '/api/samples')
    if not isinstance(health, dict) or health.get('status') != 'ok' or health.get('version') != '1.0.2':
        raise ValueError('Unexpected Agentic SOC health or version')
    if not isinstance(cases, list) or not isinstance(samples, list):
        raise ValueError('Unexpected case/sample API shape')
    if set(samples) != EXPECTED_SAMPLES:
        raise ValueError(f'Sample set mismatch: {sorted(samples)}')
    if expect_empty and cases:
        raise ValueError(f'Fresh install must have zero cases; found {len(cases)}')
    return {'version': health['version'], 'cases': len(cases), 'samples': len(samples),
            'indexed_skills': health.get('indexed_skills')}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='Agentic SOC local first-run smoke check')
    p.add_argument('--url', default='http://127.0.0.1:8000')
    p.add_argument('--expect-empty', action='store_true', help='fail if any case already exists')
    a = p.parse_args(argv)
    try:
        summary = check_install(a.url, a.expect_empty)
        print('PASS Agentic SOC fresh-install API checks:', json.dumps(summary))
        return 0
    except (RuntimeError, ValueError) as exc:
        print(f'FAIL {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
