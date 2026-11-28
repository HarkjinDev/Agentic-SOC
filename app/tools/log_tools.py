import re
from collections import Counter
from urllib.parse import unquote

ACCESS_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
)

SUSPICIOUS = (
    ('path_traversal', re.compile(r'\.\./|%2e%2e|%252e|%2f\.\.|%5c', re.I)),
    ('sensitive_file_probe', re.compile(r'/etc/passwd|/proc/self|/\.env|/wp-config\.php|/\.git/', re.I)),
    ('sql_injection_pattern', re.compile(r'(?:\bunion\b.{0,20}\bselect\b|(?:\bor\b|\band\b).{0,5}1=1)', re.I)),
    ('script_injection_pattern', re.compile(r'<script|%3cscript|javascript:', re.I)),
)


def log_parse(raw_log: str):
    if len(raw_log) > 250_000:
        raise ValueError('Log too large (250000 characters maximum)')
    lines = raw_log.splitlines()
    parsed, invalid = [], []
    for i, line in enumerate(lines, 1):
        match = ACCESS_PATTERN.match(line)
        if not match:
            if line.strip():
                invalid.append({'line': i, 'message': 'Unsupported log format'})
            continue
        d = match.groupdict()
        parsed.append({
            'evidence_id': f'log-line-{i}',
            'line': i,
            'ip': d['ip'], 'timestamp': d['timestamp'],
            'method': d['method'], 'path': d['path'],
            'protocol': d['protocol'], 'status': int(d['status']),
            'size': int(d['size']) if d['size'].isdigit() else None,
        })
    return {'status': 'completed', 'tool': 'log_parse', 'source': 'supplied_raw_log',
            'total_lines': len(lines), 'parsed_count': len(parsed),
            'records': parsed, 'unparsed': invalid,
            'limitations': 'Only common/combined-prefix Apache or Nginx access logs supported.'}


def web_log_analyze(raw_log: str):
    return web_log_analyze_parsed(log_parse(raw_log))


def web_log_analyze_parsed(parsed: dict):
    """Analyze a previously normalized access log without parsing it twice."""
    if not isinstance(parsed, dict) or parsed.get('status') != 'completed':
        raise ValueError('A completed normalized log parse is required')
    findings = []
    by_status = Counter()
    by_ip = Counter()
    for rec in parsed['records']:
        by_status[str(rec['status'])] += 1
        by_ip[rec['ip']] += 1
        decoded = unquote(rec['path'])[:4096]
        for label, pattern in SUSPICIOUS:
            if pattern.search(rec['path']) or pattern.search(decoded):
                findings.append({'evidence_id': rec['evidence_id'],
                                 'indicator': label, 'ip': rec['ip'],
                                 'path': rec['path'], 'status': rec['status'],
                                 'note': 'Pattern match only; successful exploitation not verified.'})
    return {'status': 'completed', 'tool': 'web_log_analyze',
            'source': 'supplied_raw_log', 'matched': findings,
            'status_counts': dict(by_status), 'source_ip_counts': dict(by_ip),
            'parsed_count': parsed['parsed_count'],
            'limitations': 'HTTP status and path alone cannot establish file access, compromise, or data leakage.'}


def registered_tools():
    """Public catalog: ingest-only parser + 18 Harness tools (19 total)."""
    from ..core.harness import ROLE_TOOLS
    from .sigma_validate import dependency_available
    names = [
        'log_parse', 'web_log_analyze', 'windows_auth_analyze',
        'windows_process_correlate', 'multisource_correlate', 'ioc_lookup',
        'sigma_lint', 'attack_lookup', 'security_event_triage',
        'windows_auth_timeline', 'web_attack_sequence', 'endpoint_process_analyze',
        'network_flow_analyze', 'dns_analyze', 'security_control_correlate', 'sigma_validate',
        'identity_access_review','exfil_transfer_review','password_spray_review',
    ]
    items=[]
    for name in names:
        status = ('implemented_opt_in' if name=='ioc_lookup' else
                  'implemented_local_import_required' if name=='attack_lookup' else
                  'needs_pysigma' if name=='sigma_validate' and not dependency_available() else
                  'implemented')
        items.append({'name':name,'status':status,'read_only':True,
                      'external_api':name=='ioc_lookup',
                      'allowed_roles':['INGEST'] if name=='log_parse' else
                                      [role for role,allowed in ROLE_TOOLS.items() if name in allowed],
                      'source':'supplied_case',
                      'version':'0.7.9' if name in names[8:] else 'legacy'})
    return items
