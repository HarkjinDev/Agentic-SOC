"""Read-only correlation of supplied Windows Security event objects.

The order is the supplied list order, never an inferred event timestamp.
No authentication is verified and no attack success is asserted.
"""
from collections import defaultdict


def windows_auth_analyze(events):
    if not isinstance(events, list):
        raise ValueError('events must be an array')
    groups = defaultdict(list)
    supported = 0
    for idx, rec in enumerate(events[:100]):
        if not isinstance(rec, dict):
            continue
        try:
            event_id = int(rec.get('event_id'))
        except (TypeError, ValueError, OverflowError):
            continue
        if event_id not in (4624, 4625):
            continue
        supported += 1
        username = str(rec.get('user') or rec.get('target_user') or '')[:120]
        source = str(rec.get('source_ip') or rec.get('ip') or '')[:80]
        if not username or not source:
            continue
        evidence_id = str(rec.get('id') or f'event-{idx + 1}')[:110]
        groups[(username, source)].append((idx, event_id, evidence_id))
    patterns = []
    for (account, source_ip), records in sorted(groups.items())[:40]:
        first_success = next((index for index, kind, _ in records if kind == 4624), None)
        preceding = [rec for rec in records if rec[1] == 4625 and first_success is not None and rec[0] < first_success]
        if first_success is not None and len(preceding) >= 2:
            patterns.append({
                'pattern': 'reported_failures_followed_by_success',
                'account': account, 'source_ip': source_ip,
                'preceding_failure_count': len(preceding),
                'evidence_refs': [ref for _, _, ref in records][:30],
                'status': 'observed_sequence_only',
            })
    return {
        'status': 'completed', 'tool': 'windows_auth_analyze',
        'source': 'supplied_case.events',
        'supported_event_count': supported,
        'pattern_count': len(patterns), 'patterns': patterns,
        'limitations': 'Supplied list order only; no clock timing, log authenticity, brute-force success, or account compromise verified.',
    }



def windows_process_correlate(events):
    """Potential logon -> process follow-up by *supplied list order*.

    Same account and host required. Without accurate timestamps, logon IDs
    and session IDs this is a candidate, not an established process lineage.
    """
    if not isinstance(events, list):
        raise ValueError('events must be an array')
    successes = {}
    patterns = []
    for index, rec in enumerate(events[:100]):
        if not isinstance(rec, dict):
            continue
        try:
            kind = int(rec.get('event_id'))
        except (TypeError, ValueError, OverflowError):
            continue
        user = str(rec.get('user') or rec.get('target_user') or rec.get('account') or '').casefold()[:120]
        host = str(rec.get('target_host') or rec.get('host') or '').casefold()[:120]
        if not user or not host:
            continue
        ref = str(rec.get('id') or f'event-{index+1}')[:110]
        key = (user, host)
        if kind == 4624:
            successes[key] = ref
        elif kind == 4688 and key in successes:
            patterns.append({'kind': 'reported_logon_then_process',
                             'account': user, 'host': host,
                             'evidence_refs': [successes[key], ref],
                             'status': 'candidate_only'})
    return {'tool':'windows_process_correlate','status':'completed',
            'pattern_count':len(patterns),'patterns':patterns[:30],
            'limitations':'Supplied list order only; host/account equality is not a proven session link, and no time window is validated.'}
