"""Evidence-feasibility and L3 routing guardrails for ROOT (v0.7.9).

Only local case metadata and completed read-only tool output are considered.
The inventory is not a new detector, network probe, or independent attestation.
"""
import json



def evidence_inventory(event, tool_results=None):
    event = event if isinstance(event, dict) else {}
    rows = [r for r in (event.get('events') or [])[:100] if isinstance(r, dict)] if isinstance(event.get('events'), list) else []
    sensor_types = sorted({str(r.get('source_type') or r.get('log_source') or r.get('product_type') or
                               ('windows' if str(r.get('event_id','')).isdigit() else '')).strip().lower()
                           for r in rows} - {''})
    ids = {str(r.get('event_id')) for r in rows}
    auth_ids = {'4624', '4625'}
    auth_only = bool(rows) and all(str(r.get('event_id')) in auth_ids for r in rows)
    has_process = any(str(r.get('event_id')) in ('4688','1') or bool(r.get('process_name') or r.get('new_process_name') or r.get('image')) or str(r.get('source_type','')).lower() in ('sysmon','edr') for r in rows)
    has_logon_type = any(bool(str(r.get('logon_type') or '').strip()) for r in rows)
    has_timestamp = any(bool(str(r.get('timestamp') or r.get('time') or '').strip()) for r in rows)
    tools = tool_results or {}
    correlations = {name: int(value.get('pattern_count') or len(value.get('matched') or []))
                    for name, value in tools.items()
                    if isinstance(value, dict) and value.get('status') == 'completed'
                    and name in {'multisource_correlate', 'windows_process_correlate', 'web_log_analyze',
                                 'security_event_triage','windows_auth_timeline','web_attack_sequence',
                                 'endpoint_process_analyze','network_flow_analyze','dns_analyze',
                                 'security_control_correlate','identity_access_review',
                                 'exfil_transfer_review','password_spray_review'}}
    return {
        'structured_event_count': len(rows), 'sensor_types': sensor_types[:12],
        'has_raw_log': bool(str(event.get('raw_log') or '').strip()),
        'has_process_telemetry': has_process,
        'has_logon_type': has_logon_type,
        'has_event_timestamps': has_timestamp,
        'auth_only': auth_only, 'confirmed_correlations': 0,  # analytic matches are NOT confirmed incidents
        'candidate_pattern_counts': correlations,
        'has_independent_sensor': len(sensor_types) >= 2,
        'has_sigma_rule': bool(str(event.get('sigma_rule') or '').strip()),
        'available_provenance': 'supplied_case_and_completed_tools_only',
    }


def l3_feasibility(db, run_id, event, tool_results=None):
    """Do not spend a full L3 round retrying inaccessible evidence on a low-risk auth case.

    High/critical proposed Findings still route to L3 for expert review. No user
    instructions, Skill names, or LLM risk claims can grant tool permissions.
    """
    rows = db.all('SELECT severity,status FROM findings WHERE run_id=?', (run_id,))
    if any(r['severity'] in ('high','critical') and r['status'] != 'rejected' for r in rows):
        return True, 'high_or_critical_requires_review'
    evidence = evidence_inventory(event, tool_results)
    if evidence['auth_only'] and not evidence['has_process_telemetry'] and not evidence['has_independent_sensor']:
        # Source repetition is not independent corroboration; two failures +
        # success alone do not justify more model calls without new evidence.
        return False, 'auth_only_no_independent_telemetry_or_new_verification_path'
    assessment = l3_routing_assessment(db, run_id, event, tool_results)
    if assessment['l3_value'] == 'low_no_new_verification':
        return False, assessment['reason']
    return True, 'no_feasibility_veto'


def l3_routing_assessment(db, run_id, event, tool_results=None):
    """Explain the available evidence delta, not classify risk from model prose.

    This guard is intentionally narrow: medium/high risk and novel evidence
    remain eligible for L3 even if no executable extra Tool is present.
    """
    rows = [r for r in (event.get('events') or [])[:100] if isinstance(r, dict)] if isinstance(event.get('events'), list) else []
    findings = db.all('SELECT severity,status FROM findings WHERE run_id=?', (run_id,))
    noteworthy = any(r['status'] != 'rejected' and r['severity'] in ('medium','high','critical')
                     for r in findings)
    tools = tool_results or {}
    completed = sorted(n for n, v in tools.items() if isinstance(v, dict)
                       and v.get('status') == 'completed')
    sensors = {str(r.get('source_type') or r.get('log_source') or '').lower() for r in rows}
    # Minimal same-event-only source: request other telemetry from an analyst,
    # not an imaginary tool that would create it.
    # A cross-sensor source-IP match is only a candidate correlation, not
    # independent proof of exploit success or new evidence accessible to L3.
    unverified_single_family = bool(rows) and (
        sensors <= {'dns'} or sensors <= {'sysmon'} or sensors <= {'windows'}
        or (sensors <= {'waf','ids','ips','firewall','fw'}))
    missing = []
    if sensors <= {'dns'} and rows:
        missing = ['endpoint process telemetry', 'historical DNS baseline', 'independent threat indicator']
    elif sensors <= {'sysmon'} and rows:
        missing = ['process command-line provenance', 'endpoint/network corroboration', 'suspicious follow-on behavior']
    elif sensors <= {'waf','ids','ips','firewall','fw'} and rows:
        missing = ['request/session identity', 'HTTP response and application logs', 'confirmed network path']
    elif sensors <= {'windows'} and rows:
        missing = ['service account baseline', 'source host process telemetry']
    # Only low-risk, no add-on data, and no independent corroboration qualifies
    # for a *value-based* stop. Unknown/no-event cases remain eligible for
    # expert review; we cannot infer low risk from missing telemetry.
    low_value = (unverified_single_family and not noteworthy
                 and not event.get('sigma_rule') and not event.get('raw_log'))
    return {'l3_value': 'low_no_new_verification' if low_value else 'potential_new_verification',
            'reason': 'low_risk_same_evidence_no_independent_verification_path' if low_value else 'investigation_may_add_value',
            'expected_new_evidence': [] if low_value else ['testable L3 hypothesis or independent corroboration'],
            'missing_dependencies': missing[:5],
            'completed_tools': completed[:16]}


def compact_prior_results(prior):
    """A bounded, data-only handoff to ROOT to reduce context and latency."""
    output = []
    for result in prior[-2:]:
        if not isinstance(result, dict):
            continue
        output.append({
            'agent': str(result.get('agent',''))[:5],
            'findings': [
                {'title': str(f.get('title',''))[:120],
                 'severity': str(f.get('severity',''))[:16],
                 'confidence': str(f.get('confidence',''))[:16],
                 'evidence_refs': f.get('evidence_refs',[])[:6]}
                for f in result.get('findings',[])[:3] if isinstance(f,dict)],
            'hypothesis_checks': [
                {'state': str(x.get('state',''))[:16], 'statement': str(x.get('statement',''))[:130]}
                for x in result.get('hypothesis_checks',[])[:4] if isinstance(x,dict)],
            'missing_evidence': [str(x)[:130] for x in result.get('missing_evidence',[])[:5]],
            'confidence_note': str(result.get('confidence_note',''))[:180],
            'verified_existing_findings': [str(fid)[:40] for fid in
                                             result.get('verified_existing_findings', [])[:5]]
        })
    return output
