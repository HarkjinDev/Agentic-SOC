"""Explicit opt-in VirusTotal v3 enrichment, *never* used implicitly from logs.

The only request destination is https://www.virustotal.com/api/v3/{type}/{IOC}.
Only public IPs, DNS names and hash digests are accepted. Never log API tokens.
"""
import ipaddress
import os
import re
from urllib.parse import quote

import httpx

MAX_IOCS = 5


def normalize_ioc(value: str):
    """Return (kind, indicator) or raise ValueError. No URLs, paths or private IPs."""
    if not isinstance(value, str) or len(value) > 253:
        raise ValueError('Invalid IOC length')
    value = value.strip().lower()
    if re.fullmatch(r'[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}', value):
        return 'files', value
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        if not ip.is_global:
            raise ValueError('Private, reserved or non-routable IP lookup is prohibited')
        return 'ip_addresses', str(ip)
    if (len(value) > 253 or not re.fullmatch(r'(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', value)):
        raise ValueError('Invalid domain / indicator')
    return 'domains', value


async def lookup_iocs(values, *, api_key=None, transport=None):
    """Returns limited provider statistics. No raw VT response is retained."""
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_IOCS:
        raise ValueError(f'Provide 1–{MAX_IOCS} explicit IOC values')
    parsed = [normalize_ioc(v) for v in values]
    if len(set(parsed)) != len(parsed):
        raise ValueError('Duplicate IOC values are not allowed')
    key = api_key if api_key is not None else os.getenv('VIRUSTOTAL_API_KEY', '')
    if not key:
        return {'status': 'not_configured', 'source': 'VirusTotal v3', 'results': [],
                'note': 'No request sent. Configure VIRUSTOTAL_API_KEY on the backend.'}
    items = []
    async with httpx.AsyncClient(base_url='https://www.virustotal.com',
                                 headers={'x-apikey': key, 'accept': 'application/json'},
                                 timeout=httpx.Timeout(9.0), follow_redirects=False,
                                 transport=transport) as client:
        for kind, indicator in parsed:
            try:
                response = await client.get(f'/api/v3/{kind}/{quote(indicator, safe="")}')
                if response.status_code == 200:
                    raw = response.json().get('data', {}).get('attributes', {})
                    stats = raw.get('last_analysis_stats', {})
                    items.append({'ioc': indicator, 'type': kind, 'status': 'completed',
                                  'source': 'VirusTotal v3',
                                  'stats': {k: int(stats.get(k, 0)) for k in ('malicious', 'suspicious', 'harmless', 'undetected')
                                            if isinstance(stats.get(k, 0), int)},
                                  'last_analysis_date': raw.get('last_analysis_date'),
                                  'note': 'Vendor detections are indicators, not proof of compromise.'})
                elif response.status_code in (404, 429):
                    items.append({'ioc': indicator, 'type': kind, 'status': 'not_found' if response.status_code == 404 else 'rate_limited'})
                else:
                    items.append({'ioc': indicator, 'type': kind, 'status': 'failed', 'http_status': response.status_code})
            except (httpx.HTTPError, ValueError) as ex:
                # Avoid leaking request headers/credentials via exception string.
                items.append({'ioc': indicator, 'type': kind, 'status': 'failed', 'error_type': type(ex).__name__})
    status = 'completed' if all(i['status'] in {'completed', 'not_found'} for i in items) else 'partial_failure'
    return {'status': status, 'source': 'VirusTotal v3', 'results': items,
            'note': 'Only explicit IOCs were sent to an external provider; no other case content was transmitted.'}
