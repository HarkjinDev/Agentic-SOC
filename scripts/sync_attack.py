#!/usr/bin/env python3
"""Manually import pinned MITRE STIX 2.1 Enterprise ATT&CK into an offline read-only catalog."""
import argparse
import hashlib
import json
import os
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.tools.attack_lookup import compile_stix, data_path  # noqa: E402

MAX_BYTES = 60_000_000

def read_source(path, url):
    if path:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError('STIX file exceeds 60MB limit')
        return path.read_bytes()
    # Fixed official domain and version: never take arbitrary URLs from case events.
    with urllib.request.urlopen(url, timeout=40) as response:
        if int(response.headers.get('Content-Length', '0')) > MAX_BYTES:
            raise ValueError('STIX payload exceeds 60MB limit')
        raw = response.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError('STIX payload exceeds 60MB limit')
        return raw

def main():
    parser = argparse.ArgumentParser(description='Import Enterprise ATT&CK v20.1 (STIX 2.1) into local SOC data')
    parser.add_argument('--input', type=Path, help='Offline local STIX file; otherwise fetch official pinned file')
    parser.add_argument('--version', choices=['20.1'], default='20.1', help='Pinned supported release')
    parser.add_argument('--data-dir', type=Path, default=ROOT / 'attack-data')
    args = parser.parse_args()
    url = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json'
    raw = read_source(args.input, url)
    checksum = hashlib.sha256(raw).hexdigest()
    catalog = compile_stix(json.loads(raw), args.version, checksum,
                           'user_supplied_stix' if args.input else 'official_mitre_download')
    output = data_path(args.data_dir)
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix='.attack-', suffix='.json', dir=output.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            json.dump(catalog, out, ensure_ascii=False, separators=(',', ':'))
        os.replace(temp, output)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    print(f'Imported {len(catalog["techniques"])} techniques to {output}; upstream sha256={checksum}')
    print('Source: MITRE ATT&CK STIX 2.1; offline service performs no network sync.')

if __name__ == '__main__':
    main()
