"""Safe, read-only normalization/correlation of *supplied* SOC event samples.

No network calls, subprocesses, enrichment, or claims of verified compromise.
Only explicitly allowlisted, bounded fields enter the Fact provenance ledger.
"""
from collections import defaultdict

WINDOWS_IDS = frozenset({4624, 4625, 4688, 4672, 4648, 4768, 4769, 4776})
SOURCE_TYPES = frozenset({'edr', 'sysmon', 'firewall', 'fw', 'waf', 'ids', 'ips', 'dns', 'proxy', 'linux', 'netflow', 'vpn', 'iam', 'mfa', 'dlp', 'casb', 'approval'})


def value(obj, *names, maxlen=120):
    for name in names:
        found = obj.get(name)
        if found is not None and isinstance(found, (str, int, float)):
            return str(found)[:maxlen]
    return ''


def normalize_security_event(rec, event_id):
    """Logon fields and process metadata, not command lines/tokens/secrets."""
    if event_id not in WINDOWS_IDS:
        return None
    signal = {
        4624: 'logon_success', 4625: 'logon_failure', 4688: 'process_created',
        4672: 'privileged_logon', 4648: 'explicit_credentials',
        4768: 'kerberos_tgt_request', 4769: 'kerberos_service_ticket',
        4776: 'ntlm_credential_validation',
    }[event_id]
    return {
        'source_type': 'windows', 'event_id': event_id, 'signal': signal,
        'result': 'logon_success_reported' if event_id == 4624 else
                  'logon_failure_reported' if event_id == 4625 else signal + '_reported',
        'account': value(rec, 'user', 'target_user', 'account', maxlen=120),
        'source_ip': value(rec, 'source_ip', 'ip', 'ip_address', maxlen=80),
        'target_host': value(rec, 'target_host', 'host', 'computer', maxlen=120),
        'logon_type': value(rec, 'logon_type', maxlen=30),
        'timestamp': value(rec, 'timestamp', 'time', maxlen=90),
        'auth_package': value(rec, 'auth_package', 'authentication_package', maxlen=50),
        'process_name': value(rec, 'process_name', 'new_process_name', 'image', maxlen=180),
        'parent_process': value(rec, 'parent_process', 'parent_image', 'ParentImage', maxlen=180),
        'process_id': value(rec, 'process_id', 'pid', maxlen=30),
        # In particular DO NOT propagate CommandLine, ScriptBlock, passwords,
        # usernames in raw event messages, or unvalidated structured payloads.
    }


def normalize_generic_event(rec):
    source = value(rec, 'source_type', 'log_source', 'product_type', maxlen=24).casefold()
    if not source and (rec.get('src_ip') or rec.get('source_ip')) and (rec.get('dst_ip') or rec.get('destination_ip')):
        source = 'netflow'  # bounded structured flow tuple; not a protocol assertion
    if source not in SOURCE_TYPES:
        return None
    if source == 'fw':
        source = 'firewall'
    out = {
        'source_type': source,
        'timestamp': value(rec, 'timestamp', 'time', maxlen=90),
        'source_ip': value(rec, 'source_ip', 'src_ip', 'client_ip', maxlen=80),
        'destination_ip': value(rec, 'destination_ip', 'dst_ip', maxlen=80),
        'account': value(rec, 'user', 'account', maxlen=120),
        'host': value(rec, 'host', 'hostname', maxlen=120),
        'action': value(rec, 'action', 'verdict', maxlen=40),
        'protocol': value(rec, 'protocol', maxlen=24),
        'destination_port': value(rec, 'destination_port', 'dst_port', maxlen=6),
        'domain': value(rec, 'domain', 'query_name', 'qname', maxlen=200),
        'process_name': value(rec, 'process_name', 'new_process_name', 'image', 'Image', maxlen=180),
        'parent_process': value(rec, 'parent_process', 'parent_image', 'ParentImage', maxlen=180),
        'rule_name': value(rec, 'rule_name', 'signature', maxlen=120),
        'http_status': value(rec, 'http_status', 'status_code', maxlen=3),
        'process_guid': value(rec, 'process_guid', 'ProcessGuid', maxlen=90),
        'parent_process_guid': value(rec, 'parent_process_guid', 'ParentProcessGuid', maxlen=90),
        'process_id': value(rec, 'process_id', 'ProcessId', maxlen=30),
        'parent_process_id': value(rec, 'parent_process_id', 'ParentProcessId', maxlen=30),
        'event_id': value(rec, 'event_id', 'EventID', maxlen=12),
        'dns_response_code': value(rec, 'rcode', 'response_code', 'dns_rcode', maxlen=24),
        # Portfolio: bounded metadata only, NEVER original file content or session tokens.
        'bytes_uploaded': value(rec, 'bytes_uploaded', maxlen=16),
        'classification': value(rec, 'classification', maxlen=48),
        'file_count': value(rec, 'file_count', maxlen=9),
        # Raw payload, URL with query string, headers, commands, file contents
        # and device-specific arbitrary fields are deliberately excluded.
    }
    signals = []
    action = out['action'].lower()
    if action in ('blocked', 'block', 'deny', 'denied', 'quarantine', 'malicious'):
        signals.append('security_control_action_reported')
    if source in ('edr', 'ids', 'ips', 'waf') and out['rule_name']:
        signals.append('detection_reported')
    out['signals'] = signals
    return out


def correlate_multisource(events):
    """Candidate relationship only: same reported source IP in multiple sensor types.

    This is NOT identity attribution, temporal validation, or maliciousness.
    A source IP can be a NAT or shared proxy; timestamps may be missing.
    """
    grouped = defaultdict(list)
    for index, rec in enumerate(events[:100] if isinstance(events, list) else []):
        if not isinstance(rec, dict):
            continue
        normalized = normalize_generic_event(rec)
        if not normalized and rec.get('event_id') is not None:
            try:
                event_id = int(rec.get('event_id'))
            except (TypeError, ValueError, OverflowError):
                event_id = None
            normalized = normalize_security_event(rec, event_id)
        if not normalized:
            continue
        ip = normalized['source_ip']
        if ip:
            grouped[ip].append({'evidence_id': str(rec.get('id') or f'event-{index+1}')[:110],
                                'source_type': normalized['source_type']})
    patterns = []
    for ip, records in sorted(grouped.items())[:40]:
        types = sorted(set(row['source_type'] for row in records))
        if len(types) < 2:
            continue
        patterns.append({'kind': 'cross_sensor_ip_overlap', 'source_ip': ip,
                         'source_types': types, 'evidence_refs': [r['evidence_id'] for r in records][:30],
                         'status': 'candidate_only'})
    return {'tool':'multisource_correlate','status':'completed',
            'pattern_count':len(patterns),'patterns':patterns,
            'limitations':'Shared reported IP only; cannot establish common actor, timing, detection correctness, or compromise.'}
