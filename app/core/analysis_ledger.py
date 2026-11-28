"""Conservative provenance and intra-run finding consolidation.

Facts describe what the supplied source/tool *reported*, never that an attack
succeeded.  Finding consolidation is intentionally narrow, same-run only.
"""
import json
from datetime import datetime, timezone
import re
from uuid import NAMESPACE_URL, uuid5

from .db import utcnow, to_json


def _stable_fact_id(run_id: str, evidence_id: str) -> str:
    return 'fact-' + uuid5(NAMESPACE_URL, f'{run_id}/evidence/{evidence_id}').hex[:16]


def persist_preflight_facts(db, run_id, case_id, tool_results, agent='ROOT'):
    """Record parser evidence; later analytic matches may add signals in-place."""
    parsed = tool_results.get('log_parse', {})
    web = tool_results.get('web_log_analyze', {})
    if not isinstance(parsed, dict):
        parsed = {}
    if not isinstance(web, dict):
        web = {}
    matches_by_ref = {}
    for matched in web.get('matched', [])[:300]:
        if not isinstance(matched, dict):
            continue
        ref = str(matched.get('evidence_id', ''))
        if ref:
            matches_by_ref.setdefault(ref, set()).add(str(matched.get('indicator', ''))[:80])
    recorded = []
    for rec in parsed.get('records', [])[:500]:
        if not isinstance(rec, dict):
            continue
        ref = str(rec.get('evidence_id', ''))
        if not ref or len(ref) > 110:
            continue
        signals = sorted(matches_by_ref.get(ref, set()))
        # Limit fields. Never store raw logs, credentials, HTTP bodies or full
        # untrusted payload as a Fact in addition to the original Case.
        summary = {'method': str(rec.get('method', ''))[:20],
                   'path': str(rec.get('path', ''))[:300],
                   'status': rec.get('status'),
                   'response_size': rec.get('size'),
                   'source_ip': str(rec.get('ip', ''))[:80],
                   'timestamp': str(rec.get('timestamp', ''))[:90]}
        item = {
            'evidence_id': ref,
            'kind': 'supplied_log_observation',
            'summary': summary,
            'signals': signals,
            'sources': ['supplied_case.raw_log', 'log_parse'] + (['web_log_analyze'] if signals else []),
            'caveat': 'Supplied log plus pattern matches; neither HTTP 200 nor a pattern proves file disclosure or compromise.',
        }
        fid = _stable_fact_id(run_id, ref)
        existing = db.one('SELECT id FROM facts WHERE id=?', (fid,))
        if not existing:
            db.execute('INSERT INTO facts(id,run_id,case_id,agent,tool_name,status,fact,created_at) VALUES(?,?,?,?,?,?,?,?)',
                       (fid, run_id, case_id, agent, 'normalized_log_evidence', 'observed', to_json(item), utcnow()))
            db.emit(run_id, case_id, 'fact_recorded', {'fact_id': fid, 'evidence_id': ref,
                      'source': 'normalized_log_evidence', 'signal_count': len(signals)}, agent)
        elif signals:
            # Detector signals enrich the original normalized observation rather
            # than creating another Fact or changing the source's identity.
            old = db.one('SELECT fact FROM facts WHERE id=?', (fid,))
            try:
                previous = json.loads(old['fact']) if old else {}
            except (TypeError, json.JSONDecodeError):
                previous = {}
            merged = sorted(set(previous.get('signals', [])) | set(signals))
            if merged != previous.get('signals', []):
                previous['signals'] = merged
                previous['sources'] = sorted(set(previous.get('sources', [])) | {'web_log_analyze'})
                db.execute('UPDATE facts SET fact=? WHERE id=?', (to_json(previous), fid))
                db.emit(run_id, case_id, 'fact_enriched',
                        {'fact_id': fid, 'evidence_id': ref, 'signal_count': len(merged),
                         'source': 'web_log_analyze'}, agent)
        recorded.append(item)
    return recorded



def persist_case_event_facts(db, run_id, case_id, event, agent='ROOT'):
    """Record bounded Windows events and other supported structured telemetry.

    These are unverified *input observations*, not proof of valid authentication
    or credential compromise. No network lookup or model invocation occurs.
    """
    if not isinstance(event, dict) or not isinstance(event.get('events'), list):
        return []
    stored = []
    seen = set()
    for index, rec in enumerate(event['events'][:100]):
        if not isinstance(rec, dict):
            continue
        try:
            event_id = int(rec.get('event_id'))
        except (ValueError, TypeError, OverflowError):
            continue
        if event_id not in (4624, 4625, 4688, 4672, 4648, 4768, 4769, 4776):
            continue
        evidence_id = str(rec.get('id') or f'event-{index+1}')
        if not evidence_id or len(evidence_id) > 110 or evidence_id in seen:
            continue
        seen.add(evidence_id)
        # Explicit allowlist avoids propagating arbitrary untrusted event fields
        # (including passwords, tokens or credential material) into Fact JSON.
        source_ip = rec.get('source_ip') or rec.get('ip') or ''
        username = rec.get('user') or rec.get('target_user') or ''
        from ..tools.telemetry import normalize_security_event
        summary = normalize_security_event(rec, event_id)
        item = {
            'evidence_id': evidence_id,
            'kind': 'supplied_windows_security_event',
            'summary': summary,
            'signals': [summary['signal']],
            'sources': ['supplied_case.events'],
            'caveat': 'User-supplied Windows event fields only; outcome, ownership and compromise are not independently verified.',
        }
        fid = _stable_fact_id(run_id, evidence_id)
        if not db.one('SELECT id FROM facts WHERE id=?', (fid,)):
            db.execute('INSERT INTO facts(id,run_id,case_id,agent,tool_name,status,fact,created_at) VALUES(?,?,?,?,?,?,?,?)',
                       (fid, run_id, case_id, agent, 'case_event_evidence', 'observed', to_json(item), utcnow()))
            db.emit(run_id, case_id, 'fact_recorded',
                    {'fact_id': fid, 'evidence_id': evidence_id, 'source': 'supplied_case.events',
                     'event_id': event_id}, agent)
        stored.append(item)
    return stored


def persist_multisource_facts(db, run_id, case_id, event, agent='ROOT'):
    """Record safe allowlisted observations for WAF/FW/IDS/EDR/DNS/Proxy/Linux.

    Source claims and event timestamps are unverified, and secrets/raw payloads
    never enter the Fact ledger. The caller controls only bounded fields.
    """
    from ..tools.telemetry import normalize_generic_event
    if not isinstance(event, dict) or not isinstance(event.get('events'), list):
        return []
    recorded = []
    for index, rec in enumerate(event['events'][:100]):
        if not isinstance(rec, dict):
            continue
        try:
            windows_kind = int(rec.get('event_id'))
        except (TypeError, ValueError, OverflowError):
            windows_kind = None
        if windows_kind in (4624, 4625, 4688, 4672, 4648, 4768, 4769, 4776):
            continue
        summary = normalize_generic_event(rec)
        if summary is None:
            continue
        ref = str(rec.get('id') or f'event-{index+1}')
        if not ref or len(ref) > 110:
            continue
        fid = _stable_fact_id(run_id, ref)
        if db.one('SELECT id FROM facts WHERE id=?', (fid,)):
            continue
        item = {'evidence_id': ref, 'kind': 'supplied_multisource_event',
                'summary': summary, 'signals': summary.get('signals', []),
                'sources': ['supplied_case.events'],
                'caveat': 'Unverified supplied telemetry. Correlation does not prove common actor or compromise.'}
        db.execute('INSERT INTO facts(id,run_id,case_id,agent,tool_name,status,fact,created_at) VALUES(?,?,?,?,?,?,?,?)',
                   (fid, run_id, case_id, agent, 'case_event_evidence', 'observed', to_json(item), utcnow()))
        db.emit(run_id, case_id, 'fact_recorded', {'fact_id':fid,'evidence_id':ref,
                 'source':'supplied_case.events', 'kind': summary['source_type']}, agent)
        recorded.append(item)
    return recorded


def _auth_sequence_identity(event, refs):
    """Key a single observed 4625,4625,4624 chain to (account, source IP).

    Explicit case order is used only as reported order; elapsed time is NOT
    inferred without timestamps. Ambiguous or mixed-source evidence stays split.
    """
    if not isinstance(event, dict) or not isinstance(event.get('events'), list):
        return None
    selected = set(refs)
    grouped = {}
    for index, rec in enumerate(event['events'][:100]):
        if not isinstance(rec, dict):
            continue
        evidence_id = str(rec.get('id') or f'event-{index+1}')
        if evidence_id not in selected:
            continue
        account = str(rec.get('user') or rec.get('target_user') or '').strip().casefold()
        ip = str(rec.get('source_ip') or rec.get('ip') or '').strip().casefold()
        if not account or not ip:
            return None
        try:
            kind = int(rec.get('event_id'))
        except (ValueError, TypeError, OverflowError):
            return None
        if kind not in (4624, 4625):
            return None
        grouped.setdefault((account, ip), []).append((index, kind))
    if len(grouped) != 1:
        return None
    identity, seq = next(iter(grouped.items()))
    first_success = next((i for i, kind in seq if kind == 4624), None)
    if first_success is None:
        return None
    if sum(kind == 4625 and i < first_success for i, kind in seq) < 2:
        return None
    return identity


def _password_spray_identity(event, refs):
    """One specifically cited, time-bounded multi-account 4625 cluster.

    The anchor is the first cited failure event, not a shared NAT IP alone.
    Do not merge separate campaigns, missing timestamps, or sign-ins with
    independent proof of compromise. This is an *observed candidate* only.
    """
    failures = []
    for rid, rec in _direct_evidence_rows(event, refs):
        if str(rec.get('source_type') or rec.get('log_source') or '').casefold() not in ('windows','windows-security','security'):
            continue
        try:
            event_id = int(rec.get('event_id'))
        except (TypeError, ValueError, OverflowError):
            continue
        if event_id not in (4624, 4625):
            continue
        user = str(rec.get('user') or rec.get('target_user') or '').strip().casefold()
        ip = str(rec.get('source_ip') or rec.get('ip') or '').strip().casefold()
        host = str(rec.get('host') or rec.get('hostname') or '').strip().casefold()
        try:
            stamp = datetime.fromisoformat(str(rec.get('timestamp') or ''))
            if stamp.tzinfo is None:
                return None
            stamp = stamp.astimezone(timezone.utc)
        except (ValueError, TypeError):
            return None
        if not user or not ip or not host:
            return None
        if event_id == 4625:
            failures.append((stamp, rid, user, ip, host))
    if len(failures) < 3:
        return None
    failures.sort()
    if len({f[2] for f in failures}) < 3 or len({(f[3],f[4]) for f in failures}) != 1:
        return None
    if (failures[-1][0] - failures[0][0]).total_seconds() > 900:
        return None
    # Same source may be NAT: never call the returned identity an actor ID.
    first = failures[0]
    return (first[3],first[4],first[1])


def fact_context(db, run_id, limit=30):
    result = []
    for row in db.all('SELECT id,fact,tool_name FROM facts WHERE run_id=? ORDER BY created_at,id LIMIT ?', (run_id, limit)):
        try:
            item = json.loads(row['fact'])
        except (TypeError, json.JSONDecodeError):
            continue
        result.append({'fact_id': row['id'], 'evidence_id': item.get('evidence_id', row['id']),
                       'kind': item.get('kind', 'tool_result'),
                       'summary': item.get('summary', item.get('result_summary', {})),
                       'signals': item.get('signals', [])[:8],
                       'source': row['tool_name'], 'caveat': item.get('caveat', '')[:220]})
    return result


def finding_family(title):
    name = re.sub(r'[^a-z0-9 ]', ' ', str(title).casefold())
    name = re.sub(r'\s+', ' ', name).strip()
    # Portfolio investigation: L1/L2/L3 describe the SAME cited access or
    # transfer event with different titles. The source-specific identities in
    # upsert_finding prevent merging separate logons, uploads, or attack acts.
    if (any(x in name for x in ('remote desktop', 'remote interactive', 'rdp access'))
            and any(x in name for x in ('access', 'session', 'process sequence', 'process lineage'))
            and not any(x in name for x in ('confirmed compromise', 'credential theft',
                                            'credential dumping', 'brute forc', 'password spray',
                                            'detection gap', 'exploitat', 'malware'))):
        return 'remote_access_sequence_candidate'
    if (any(x in name for x in ('data transfer', 'external upload', 'exfiltration candidate',
                                'potential exfiltration'))
            and not any(x in name for x in ('confirmed exfiltration', 'verified theft',
                                            'proven disclosure', 'detection gap', 'policy gap',
                                            'separate upload', 'different transfer'))):
        return 'external_upload_candidate'
    # Different analyst roles describe the same DNS error observation using
    # different titles (including claims about its benign cause).
    if 'nxdomain' in name:
        return 'dns_nxdomain_activity'
    # Equivalent sensor-overlap observations may be phrased as an alert from a
    # suspicious source by L1 and a cross-sensor overlap by L2. This category
    # deliberately EXCLUDES actual exploitation and separately testable gaps.
    if (('network security alert' in name or
         ('cross sensor' in name and ('overlap' in name or 'detection' in name)) or
         'multi sensor detection overlap' in name)
            and not any(x in name for x in ('confirmed', 'exploit success',
                                            'bypass', 'policy gap', 'coverage gap',
                                            'detection gap', 'compromise'))):
        return 'sensor_detection_cluster'
    # Distinct role titles for the *same* reported parent->child event and
    # cross-control disposition must not create a new count per analyst.
    # Evidence identity guards below, not keywords alone, decide a merge.
    if (any(x in name for x in ('control', 'perimeter', 'firewall allow',
                                'security alert', 'security sequence', 'cross control'))
            and any(x in name for x in ('decision', 'discrepanc', 'inconsisten',
                                         'action', 'allow', 'sequence', 'outcome',
                                         'policy', 'uncorrelated', 'anomal'))):
        return 'control_disposition_candidate'
    if (any(x in name for x in ('process', 'lineage', 'shell initiation',
                                'shell spawn', 'spawned', 'explorer.exe', 'cmd.exe'))
            and not any(x in name for x in ('injection', 'powershell', 'malware',
                                           'exfiltrat', 'credential dump', 'persistence',
                                           'encoded', 'command execution', 'malicious', 'suspicious execution'))):
        return 'process_lineage_candidate'
    # Alert/reconnaissance/probing candidates from a WAF+IDS+FW incident often
    # refer to one observable traffic cluster. Exclude separately testable
    # policy/detection gaps, verified bypass, and actual exploit observations.
    if (any(word in name for word in ('web', 'network'))
            and any(word in name for word in ('intrusion', 'reconnaissance',
                                              'recon', 'scanning', 'attack', 'probing'))
            and not any(word in name for word in ('confirmed', 'bypass',
                                                  'policy', 'coverage', 'gap',
                                                  'exploitation success'))):
        return 'web_network_probe_candidate'
    if any(s in name for s in ('detection gap', 'coverage gap', 'blind spot', 'rule gap')):
        return 'detection_gap'
    if any(s in name for s in ('path traversal', 'directory traversal', 'local file inclusion', 'lfi attempt', 'lfi probing', 'lfi probe')):
        return 'path_traversal'
    if 'powershell' in name:
        return 'powershell_execution'
    if any(phrase in name for phrase in ('password spray', 'spraying attempt', 'spraying pattern')):
        return 'password_spray_candidate'
    # L1/L2/L3 routinely describe the same 4625 -> 4624 pattern using
    # different titles. Require the independent account/IP evidence check in
    # upsert_finding() before actually merging them.
    if (any(word in name for word in ('authentication', 'logon', 'login', 'credential', 'account'))
            and any(word in name for word in ('anomal', 'sequence', 'pattern', 'failur',
                                              'failed', 'success', 'brute force', 'guessing'))
            and not any(word in name for word in ('confirmed compromise', 'verified takeover',
                                                  'detection gap', 'confirmed c2'))):
        return 'auth_failure_then_success'
    # Normalize wording-only variants in network observations. Do not combine
    # them with process execution or proven C2 findings: upsert_finding also
    # requires evidence overlap within the SAME run.
    network_terms = ('network connection', 'network communication',
                     'external connection', 'external communication',
                     'network egress', 'external network', 'outbound connection',
                     'outbound traffic')
    if any(term in name for term in network_terms) and not any(
            term in name for term in ('confirmed c2', 'confirmed command and control',
                                      'data exfiltration')):
        return 'network_connection_candidate'
    # Only consolidate these titles if the cited Case events independently
    # demonstrate a matching failed-failed-success account/IP sequence.
    failed_then_success = (
        ('success' in name and any(t in name for t in ('failure', 'failures', 'failed', 'unsuccessful')))
        or ('brute forc' in name and any(t in name for t in ('credential', 'service account', 'authentication', 'password')))
        or ('credential guessing' in name and 'account' in name)
    )
    if failed_then_success:
        return 'auth_failure_then_success'
    return name[:140]




def _dns_observation_identity(event, refs):
    """Only merge DNS findings that point to the SAME source/domain tuple."""
    if not isinstance(event, dict) or not isinstance(event.get('events'), list):
        return None
    selected = set(refs)
    tuples = set()
    for i, rec in enumerate(event['events'][:100]):
        if not isinstance(rec, dict) or str(rec.get('id') or f'event-{i+1}') not in selected:
            continue
        source = str(rec.get('source_type') or rec.get('log_source') or '').casefold()
        if source != 'dns':
            return None
        ip = str(rec.get('source_ip') or rec.get('src_ip') or rec.get('ip') or '').casefold().strip()
        domain = str(rec.get('domain') or rec.get('query_name') or rec.get('qname') or '').casefold().rstrip('.')
        if not ip or not domain:
            return None
        tuples.add((ip, domain))
    return next(iter(tuples)) if len(tuples) == 1 else None


def _control_traffic_identity(event, refs):
    """Require a shared traffic tuple, not just title similarity or source IP."""
    if not isinstance(event, dict) or not isinstance(event.get('events'), list):
        return None
    selected = set(refs)
    tuples = set()
    for i, rec in enumerate(event['events'][:100]):
        if not isinstance(rec, dict) or str(rec.get('id') or f'event-{i+1}') not in selected:
            continue
        source = str(rec.get('source_type') or rec.get('log_source') or '').casefold()
        if source not in ('waf','ids','ips','firewall','web','proxy'):
            return None
        src = str(rec.get('source_ip') or rec.get('src_ip') or '').casefold().strip()
        dst = str(rec.get('destination_ip') or rec.get('dst_ip') or '').casefold().strip()
        port = str(rec.get('destination_port') or rec.get('dst_port') or '').strip()
        if not src or not dst:
            return None
        tuples.add((src, dst, port))
    return next(iter(tuples)) if len(tuples) == 1 else None


def _direct_evidence_rows(event, refs):
    """Case-origin observations only; tool identifiers are not event identities."""
    if not isinstance(event, dict) or not isinstance(event.get('events'), list):
        return []
    selected = set(refs)
    return [(str(row.get('id') or f'event-{i+1}'), row)
            for i, row in enumerate(event['events'][:100])
            if isinstance(row, dict) and str(row.get('id') or f'event-{i+1}') in selected]


def _sensor_detection_identity(event, refs):
    """Coalesce cited, multi-sensor alert observations from one traffic tuple.

    Do not infer a shared HTTP request or merge a single generic source-IP
    assertion. Cited references must include at least two distinct sensors;
    upsert_finding additionally requires overlapping direct evidence IDs.
    """
    rows = _direct_evidence_rows(event, refs)
    sensors = {str(r.get('source_type') or r.get('log_source') or '').casefold()
               for _, r in rows}
    if len(sensors.intersection({'waf', 'ids', 'ips', 'firewall', 'fw'})) < 2:
        return None
    return _control_traffic_identity(event, [rid for rid, _ in rows])


def _control_disposition_identity(event, refs):
    """Merge a candidate disposition observation, NOT a proven policy bypass.

    A common tuple does NOT establish the same HTTP request, same network
    session, or a configuration error. Those require independent evidence.
    """
    rows = _direct_evidence_rows(event, refs)
    sources = {str(r.get('source_type') or r.get('log_source') or '').casefold()
               for _, r in rows}
    if not sources.intersection({'waf', 'ids', 'ips'}) or not sources.intersection({'firewall', 'fw'}):
        return None
    identity = _control_traffic_identity(event, [rid for rid, _ in rows])
    return identity if identity and len(rows) >= 2 else None


def _process_lineage_identity(event, refs):
    """Identity of a *specific child event*, not just an image name or host.

    Parent GUID can identify the parent event from the case, but different
    child events sharing a parent always remain different Findings. Inference
    never fabricates a GUID or asserts that case metadata is authentic.
    """
    rows = _direct_evidence_rows(event, refs)
    children = []
    for rid, row in rows:
        src = str(row.get('source_type') or row.get('log_source') or '').casefold()
        try:
            event_id = int(row.get('event_id'))
        except (TypeError, ValueError, OverflowError):
            event_id = None
        if src not in ('sysmon', 'edr', 'windows') or (src == 'sysmon' and event_id != 1) or (src == 'windows' and event_id != 4688):
            return None
        parent = str(row.get('parent_image') or row.get('ParentImage') or row.get('parent_process') or '').strip().casefold()
        child = str(row.get('image') or row.get('Image') or row.get('process_name') or row.get('new_process_name') or '').strip().casefold()
        if not parent or not child:
            continue  # cited parent observation is allowed as supporting data
        host = str(row.get('host') or row.get('hostname') or row.get('computer') or '').strip().casefold()
        parent_guid = str(row.get('ParentProcessGuid') or row.get('parent_process_guid') or '').strip().casefold()
        # Event reference is essential: two child processes may share all
        # remaining fields. No broad parent-name based merge.
        children.append((host, rid, parent_guid, parent, child))
    return children[0] if len(children) == 1 else None


def _remote_access_identity(event, refs):
    """Exactly one cited Windows 4624 for the target login and its account/IP/host.

    A process-only Finding is distinct; a second 4624 is a different login.
    Match the *evidence event*, never source IP alone or narrative text.
    """
    matches = []
    for rid, row in _direct_evidence_rows(event, refs):
        try:
            eid = int(row.get('event_id'))
        except (ValueError, TypeError, OverflowError):
            eid = None
        source = str(row.get('source_type') or row.get('log_source') or '').casefold()
        if source not in ('windows', 'windows-security', 'security') or eid != 4624:
            continue
        account = str(row.get('user') or row.get('account') or '').strip().casefold()
        ip = str(row.get('source_ip') or row.get('src_ip') or '').strip().casefold()
        host = str(row.get('host') or row.get('target_host') or '').strip().casefold()
        if account and ip and host:
            matches.append((rid, account, ip, host))
    return matches[0] if len(matches) == 1 else None


def _external_upload_identity(event, refs):
    """One specifically cited Proxy/CASB upload (never a generic DLP hit).

    Source event ID disambiguates two uploads with the same volume/domain.
    The portfolio case cites its Proxy event in all three agent Findings.
    """
    rows = _direct_evidence_rows(event, refs)
    uploads = []
    for rid, row in rows:
        src = str(row.get('source_type') or row.get('log_source') or '').casefold()
        action = str(row.get('action') or row.get('operation') or '').casefold()
        if src not in ('proxy', 'casb') or action not in ('upload', 'file_upload', 'put', 'post'):
            continue
        account = str(row.get('user') or row.get('account') or '').strip().casefold()
        host = str(row.get('host') or row.get('hostname') or '').strip().casefold()
        domain = str(row.get('destination_domain') or row.get('domain') or '').strip().casefold()
        amount = str(row.get('bytes_uploaded') or '')
        if account and host and domain and amount:
            uploads.append((src, rid, account, host, domain, amount))
    proxy = [x for x in uploads if x[0] == 'proxy']
    if len(proxy) == 1:
        return proxy[0][1:]
    # Do not coalesce CASB-only and Proxy-only events without a stable request ID.
    if not proxy and len(uploads) == 1:
        return uploads[0][1:]
    return None


def upsert_finding(db, run_id, case_id, agent, finding):
    """Same-family AND shared evidence: consolidate; keep immutable revisions.

    Never silently combine separate evidence sets, distinct detection gaps, or
    Findings from other runs. A human's reviewed/rejected status is preserved.
    """
    from uuid import uuid4
    family = finding_family(finding['title'])
    refs = list(dict.fromkeys(finding['evidence_refs']))
    # Promote only a proven same-source, same-host, <=15 min multi-account
    # *failure pattern* to a spray candidate family. Generic same-account
    # failure->success clusters keep their prior, narrower identity logic.
    payload = db.get_case(case_id)['payload']
    spray_related = {'auth_failure_then_success','password_spray_candidate'}
    spray_key = (_password_spray_identity(payload, refs)
                 if family in spray_related else None)
    if spray_key is not None:
        family = 'password_spray_candidate'
    guarded = {
        'auth_failure_then_success': _auth_sequence_identity,
        'password_spray_candidate': _password_spray_identity,
        'dns_nxdomain_activity': _dns_observation_identity,
        'web_network_probe_candidate': _control_traffic_identity,
        'sensor_detection_cluster': _sensor_detection_identity,
        'control_disposition_candidate': _control_disposition_identity,
        'process_lineage_candidate': _process_lineage_identity,
        'remote_access_sequence_candidate': _remote_access_identity,
        'external_upload_candidate': _external_upload_identity,
    }
    row = db.get_case(case_id) if family in guarded else None
    identity = guarded[family](row['payload'],refs) if row else None
    existing = None
    for candidate in db.all('SELECT id,title,evidence_refs FROM findings WHERE run_id=?', (run_id,)):
        stored_refs = json.loads(candidate['evidence_refs'])
        stored_family = finding_family(candidate['title'])
        if stored_family in spray_related and _password_spray_identity(payload, stored_refs) is not None:
            stored_family = 'password_spray_candidate'
        if stored_family != family:
            continue
        if not set(refs).intersection(stored_refs):
            continue
        if family in guarded:
            if identity is None or guarded[family](row['payload'], stored_refs) != identity:
                continue
        existing = candidate
        break
    if existing:
        finding_id = existing['id']
        previous = json.loads(existing['evidence_refs'])
        merged_refs = list(dict.fromkeys(previous + refs))[:48]
        # Latest agent is the authoritative *proposed* assessment. This is
        # intentionally NOT a confirmation: analyst review status is preserved.
        # Keep earlier perspectives in append-only finding_revisions.
        # The latest evidence-validated assessment replaces stale mappings.
        # Earlier hypotheses remain available in immutable finding_revisions.
        techniques = list(dict.fromkeys(finding.get('attack_techniques', [])))[:8]
        db.execute("""UPDATE findings SET title=?, severity=?, confidence=?, evidence_refs=?,
                   attack_techniques=?, rationale=? WHERE id=?""",
                   (finding['title'], finding['severity'], finding['confidence'], to_json(merged_refs),
                    to_json(techniques), finding['rationale'], finding_id))
        action = 'finding_updated'
    else:
        finding_id = 'finding-' + uuid4().hex[:12]
        db.execute('INSERT INTO findings(id,run_id,case_id,agent,title,severity,confidence,status,evidence_refs,attack_techniques,rationale,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                   (finding_id, run_id, case_id, agent, finding['title'], finding['severity'],
                    finding['confidence'], 'proposed', to_json(refs),
                    to_json(finding.get('attack_techniques', [])), finding['rationale'], utcnow()))
        action = 'finding_proposed'
    db.execute('INSERT INTO finding_revisions(finding_id,run_id,agent,title,severity,confidence,evidence_refs,attack_techniques,rationale,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
               (finding_id, run_id, agent, finding['title'], finding['severity'], finding['confidence'],
                to_json(refs), to_json(finding.get('attack_techniques', [])), finding['rationale'], utcnow()))
    db.emit(run_id, case_id, action, {'finding_id': finding_id, 'title': finding['title'],
            'severity': finding['severity'], 'confidence': finding['confidence'],
            'family': family, 'consolidated': bool(existing)}, agent)
    return finding_id, bool(existing)


def attach_validation_to_existing_findings(db, run_id, case_id, agent, checks, event,
                                           *, max_checks=4):
    """Attach cited L2/L3 *assessments*, when no new Finding was proposed.

    A check must refer to evidence for the existing Finding. Its model-written
    statement is always labelled as a verification assessment, not a Fact.
    Revisions preserve the original title/severity/confidence/ATT&CK and analyst
    review status. Unrelated findings receive no revisions.
    """
    if agent not in ('L2','L3') or not isinstance(checks, list):
        return []
    selected = [c for c in checks[:8] if isinstance(c, dict)
                and c.get('state') in ('supported','refuted','unverified')
                and isinstance(c.get('evidence_refs'), list) and c['evidence_refs']]
    if not selected:
        return []
    updated = []
    for row in db.all('SELECT * FROM findings WHERE run_id=? ORDER BY created_at,id', (run_id,)):
        if row['status'] != 'proposed':
            continue  # Never silently change analyst-reviewed/rejected content.
        prior_refs = set(json.loads(row['evidence_refs']))
        family = finding_family(row['title'])
        matches = []
        event_ids = {str(rec.get('id') or f'event-{i+1}') for i,rec in enumerate(
            (event.get('events') or [])[:100]) if isinstance(rec,dict)}
        for c in selected:
            check_refs = set(str(x) for x in c['evidence_refs'])
            # Same *direct evidence* or a carefully scoped process/traffic
            # identity. Tool Fact IDs alone never create an identity.
            overlap = bool(check_refs & prior_refs & event_ids)
            if not overlap and family in ('control_disposition_candidate','web_network_probe_candidate'):
                identity_a = _control_traffic_identity(event, prior_refs)
                identity_b = _control_traffic_identity(event, check_refs)
                overlap = identity_a is not None and identity_a == identity_b
            if not overlap and family == 'process_lineage_candidate':
                identity_a = _process_lineage_identity(event, prior_refs)
                identity_b = _process_lineage_identity(event, check_refs)
                overlap = identity_a is not None and identity_a == identity_b
            if overlap:
                matches.append(c)
        if not matches:
            continue
        # Avoid excessive model text and keep original rationale visible.
        chosen = matches[:max_checks]
        notes = []
        cited = list(json.loads(row['evidence_refs']))
        for c in chosen:
            state = c['state']
            statement = ' '.join(str(c.get('statement','')).split())[:180]
            reason = ' '.join(str(c.get('reason','')).split())[:180]
            refs = [str(r) for r in c['evidence_refs'] if isinstance(r, str)][:12]
            for ref in refs:
                if ref not in cited:
                    cited.append(ref)
            notes.append(f'[{agent} {state} (agent assessment; not an independent fact)] '
                         f'{statement} [refs: {", ".join(refs)}]. {reason}')
        base = str(row['rationale'])
        addition = ' '.join(notes)
        remaining = 1600 - len(base) - len(' | Verification: ')
        if remaining < 60:
            # Preserve the original rationale; detailed checks remain in
            # agent_message and the verification timeline record.
            new_rationale = base
        else:
            new_rationale = base + ' | Verification: ' + addition[:remaining]
        db.execute('UPDATE findings SET rationale=?,evidence_refs=? WHERE id=?',
                   (new_rationale, to_json(cited[:48]), row['id']))
        db.execute("""INSERT INTO finding_revisions(finding_id,run_id,agent,title,severity,confidence,
                       evidence_refs,attack_techniques,rationale,created_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                   (row['id'],run_id,agent,row['title'],row['severity'],row['confidence'],
                    to_json(cited[:48]),row['attack_techniques'],new_rationale,utcnow()))
        db.emit(run_id, case_id, 'finding_validation_attached', {
            'finding_id':row['id'],'source_agent':agent,
            'check_count':len(chosen), 'states':[c['state'] for c in chosen],
            'verification_only':True,'reclassified':False,
            'technique_ids_unchanged':True,'review_status_unchanged':True,
        }, agent)
        updated.append(row['id'])
    return updated


def choose_l3_escalation(db, run_id, operator_force=False):
    """Transparent deterministic policy, never an unsupervised external action."""
    if operator_force:
        return True, 'operator_requested'
    high = db.one("SELECT id FROM findings WHERE run_id=? AND severity IN ('high','critical') AND status!='rejected' LIMIT 1", (run_id,))
    if high:
        return True, 'high_or_critical_finding'
    return False, 'no_high_priority_finding; no_operator_override'



def choose_l3_policy(db, run_id, operator_force=False, policy='conservative', tool_results=None):
    """Deterministic read-only routing, never claims confirmed incident severity.

    Risk-aware is an explicit per-run opt-in. It cannot be triggered by a
    user-controlled severity alone unless at least one medium finding is
    backed by case evidence and a second independent source is reported.
    """
    decision, reason = choose_l3_escalation(db, run_id, operator_force)
    if decision or policy != 'risk_aware':
        return decision, reason
    findings = db.all("SELECT severity,confidence,evidence_refs,status FROM findings WHERE run_id=?", (run_id,))
    medium_uncertain = any(f['status'] != 'rejected' and f['severity'] == 'medium'
                           and f['confidence'] == 'low' and len(json.loads(f['evidence_refs'])) >= 2
                           for f in findings)
    if not medium_uncertain:
        return False, 'risk_aware_not_triggered:no_medium_low_confidence_multi_evidence'
    tools = tool_results or {}
    for name in ('multisource_correlate', 'windows_process_correlate'):
        item = tools.get(name, {})
        if isinstance(item, dict) and item.get('status') == 'completed' and item.get('pattern_count', 0) > 0:
            return True, f'risk_aware:medium_low_confidence_and_{name}_candidate'
    return False, 'risk_aware_not_triggered:no_independent_correlation'
