"""v0.7.9: bounded offline SOC analyzers on supplied events only.

All returned patterns are *candidates*, not validated attacks. No tool here
uses a network connection, filesystem, subprocess, or arbitrary model arguments.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from math import log2

from .log_tools import log_parse, SUSPICIOUS
from .telemetry import normalize_generic_event, normalize_security_event, value

LIMIT = 100


def _rows(events):
    return [(i, rec) for i, rec in enumerate(events[:LIMIT]) if isinstance(rec, dict)] if isinstance(events, list) else []


def _ref(i, rec):
    return str(rec.get('id') or f'event-{i+1}')[:110]


def _event_id(rec):
    try:
        return int(rec.get('event_id', rec.get('EventID')))
    except (ValueError, TypeError, OverflowError):
        return None


def _source(rec):
    name = value(rec, 'source_type', 'log_source', 'product_type', maxlen=24).casefold()
    if name == 'fw':
        return 'firewall'
    if not name and _event_id(rec) in (4624, 4625, 4688, 4672, 4648, 4768, 4769, 4776):
        return 'windows'
    if not name and (rec.get('src_ip') or rec.get('source_ip')) and (rec.get('dst_ip') or rec.get('destination_ip')):
        return 'netflow'
    return name


def _time(rec):
    """Only timezone-aware timestamps are comparable. Never trust list order as time."""
    val = value(rec, 'timestamp', 'time', maxlen=90)
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val.replace('Z', '+00:00'))
        return dt.astimezone(timezone.utc) if dt.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _pattern(kind, refs, **extra):
    return {'kind': kind, 'status': 'candidate_only', 'evidence_refs': list(dict.fromkeys(refs))[:30], **extra}


def security_event_triage(events):
    """Count typed events and report missing context; never assert incident severity."""
    source_counts, event_counts, actions, matched_refs = Counter(), Counter(), Counter(), []
    for i, r in _rows(events):
        source = _source(r)
        if source not in {'windows','sysmon','edr','waf','ids','ips','firewall','dns','netflow','proxy','linux','vpn','iam','mfa','dlp','casb','approval'}:
            continue
        source_counts[source] += 1
        ident = _event_id(r)
        if ident is not None:
            event_counts[str(ident)] += 1
        action = value(r, 'action', 'verdict', maxlen=40).casefold()
        if action:
            actions[action] += 1
        if source in {'edr','ids','ips','waf'} and value(r, 'rule_name', 'signature'):
            matched_refs.append(_ref(i,r))
    return {'tool':'security_event_triage','status':'completed','source':'supplied_case.events',
            'processed_count':sum(source_counts.values()),'source_counts':dict(source_counts),
            'event_id_counts':dict(event_counts),'action_counts':dict(actions),
            'pattern_count':int(bool(matched_refs)),
            'patterns':[_pattern('reported_security_alerts',matched_refs)] if matched_refs else [],
            'limitations':'Source classifications, detection names, and actions are supplied claims; neither alert nor blocking establishes compromise.'}


def windows_auth_timeline(events):
    """Timestamp-validated windows logon analysis; no chronology from array order."""
    ids = {4624,4625,4672,4768,4769,4776,4648}
    groups = defaultdict(list)
    for i, r in _rows(events):
        kind = _event_id(r)
        if kind not in ids or _source(r) not in ('windows',''):
            continue
        account = value(r, 'user', 'target_user', 'account').casefold()
        ip = value(r, 'source_ip', 'ip', 'ip_address', maxlen=80)
        if not account:
            continue
        groups[(account, ip)].append((_time(r), kind, _ref(i,r), value(r, 'logon_type', maxlen=30)))
    patterns, missing_time = [], 0
    supported = sum(map(len, groups.values()))
    for (account, ip), rows in sorted(groups.items())[:40]:
        valid = all(dt is not None for dt, _, _, _ in rows)
        missing_time += sum(dt is None for dt, _, _, _ in rows)
        failures = [r for r in rows if r[1] == 4625]
        successes = [r for r in rows if r[1] == 4624]
        if not (failures or successes):
            continue
        if valid:
            by_time = sorted(rows, key=lambda r: r[0])
            for pos, current in enumerate(by_time):
                if current[1] != 4624:
                    continue
                preceding = [x for x in by_time[:pos] if x[1] == 4625]
                if len(preceding) >= 2:
                    patterns.append(_pattern('timestamped_auth_failures_before_success',
                       [x[2] for x in preceding[-10:]] + [current[2]], account=account,
                       source_ip=ip, failure_count=len(preceding),
                       window_seconds=int((current[0]-preceding[0][0]).total_seconds()),
                       logon_types=sorted({x[3] for x in by_time if x[3]})))
                    break
        elif failures and successes:
            patterns.append(_pattern('auth_sequence_unverified_no_timestamps',
                    [r[2] for r in rows], account=account, source_ip=ip,
                    failure_count=len(failures), success_count=len(successes),
                    ordering='unverified'))
    return {'tool':'windows_auth_timeline','status':'completed','source':'supplied_case.events',
            'supported_event_count':supported,'timestamp_missing_count':missing_time,
            'pattern_count':len(patterns),'patterns':patterns[:30],
            'limitations':'Only fully timezone-aware timestamp groups support chronology. A failure-before-success pattern alone cannot prove brute force or compromise.'}


def _apache_time(rec):
    """Apache/Nginx common log zone-aware timestamp only."""
    try:
        return datetime.strptime(str(rec.get('timestamp','')), '%d/%b/%Y:%H:%M:%S %z').astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def web_attack_sequence(raw_log):
    """Access-log patterns with strict IP/time grouping and limited decoded paths."""
    from urllib.parse import unquote
    parsed = log_parse(raw_log)
    by_ip = defaultdict(list)
    for rec in parsed['records'][:LIMIT]:
        decoded = unquote(rec['path'][:4096])
        labels = sorted({label for label,pat in SUSPICIOUS if pat.search(rec['path']) or pat.search(decoded)})
        if labels:
            by_ip[rec['ip']].append((rec, labels))
    patterns=[]
    for ip, hits in sorted(by_ip.items())[:40]:
        parsed_times = [_apache_time(rec) for rec,_ in hits]
        verified = bool(parsed_times) and all(t is not None for t in parsed_times)
        window_seconds = int((max(parsed_times)-min(parsed_times)).total_seconds()) if verified else None
        patterns.append(_pattern('web_suspicious_request_group',
            [item[0]['evidence_id'] for item in hits], source_ip=ip,
            matched_request_count=len(hits), indicators=sorted({x for _,labels in hits for x in labels}),
            http_status_counts=dict(Counter(str(r['status']) for r,_ in hits)),
            timing_verified=verified, window_seconds=window_seconds,
            timing_basis='parsed_apache_log_timestamps' if verified else 'not_available'))
    return {'tool':'web_attack_sequence','status':'completed','source':'supplied_raw_log',
            'parsed_count':parsed['parsed_count'],'pattern_count':len(patterns),'patterns':patterns,
            'limitations':'Grouping is by supplied source IP, not an authenticated actor or validated time window. HTTP 200 does not establish exploitation.'}


def endpoint_process_analyze(events):
    """Explicit process-parent identifiers where available; otherwise observations."""
    rows=[]
    for i, r in _rows(events):
        source = _source(r)
        if not ((_event_id(r)==4688 and source in ('','windows')) or
                (_event_id(r)==1 and source=='sysmon') or source=='edr'):
            continue
        proc = value(r,'process_name','new_process_name','image','Image',maxlen=180)
        parent = value(r,'parent_process','parent_image','ParentImage',maxlen=180)
        host = value(r,'target_host','host','computer',maxlen=120)
        if not proc:
            continue
        rows.append({'ref':_ref(i,r), 'process':proc, 'parent':parent,
                     'host':host, 'pid':value(r,'process_id','pid','ProcessId',maxlen=30),
                     'parent_pid':value(r,'parent_process_id','parent_pid','ParentProcessId',maxlen=30),
                     'process_guid':value(r,'process_guid','ProcessGuid',maxlen=90),
                     'parent_guid':value(r,'parent_process_guid','ParentProcessGuid',maxlen=90),
                     'logon_id':value(r,'logon_id','LogonId',maxlen=80),
                     'time':_time(r)})
    patterns=[]
    for r in rows:
        refs=[r['ref']]
        link='not_verified'
        # Stronger links must be explicit parent PID on same host, or GUID match.
        parents=[p for p in rows if p is not r and p['host'] and p['host']==r['host'] and
                 ((r['parent_guid'] and p['process_guid']==r['parent_guid']) or
                  (r['parent_pid'] and p['pid']==r['parent_pid'] and r['time'] and p['time'] and p['time']<=r['time']))]
        if parents:
            refs=[parents[0]['ref'],r['ref']]
            link='explicit_guid_or_timestamped_parent_pid'
        if r['parent'] or parents:
            patterns.append(_pattern('reported_process_parent_relationship',refs,
                 process_name=r['process'],parent_process_name=r['parent'],host=r['host'],
                 linkage=link))
    return {'tool':'endpoint_process_analyze','status':'completed','source':'supplied_case.events',
            'processed_count':len(rows),'pattern_count':len(patterns),'patterns':patterns[:30],
            'limitations':'Process names or matching PID alone do not prove lineage. Stronger links require explicit GUID or timestamped same-host PID; no command-line content is retained.'}


def network_flow_analyze(events):
    """Only observe supplied 5-tuples and reported counts, never probe endpoints."""
    groups=defaultdict(list)
    for i, r in _rows(events):
        if _source(r) not in ('netflow','firewall','proxy'):
            continue
        source=value(r,'source_ip','src_ip','client_ip',maxlen=80)
        dest=value(r,'destination_ip','dst_ip',maxlen=80)
        if not source or not dest:
            continue
        key=(source,dest,value(r,'destination_port','dst_port',maxlen=6),value(r,'protocol',maxlen=24))
        supplied=r.get('connection_count')
        # avoid treating attacker-controlled huge or arbitrary strings as actual measurements
        count = supplied if type(supplied) is int and 1 <= supplied <= 1000000 else None
        groups[key].append((_ref(i,r), count, _time(r)))
    patterns=[]
    for key,records in sorted(groups.items())[:40]:
        actual=sum(c or 0 for _,c,_ in records)
        if len(records) >= 2 or actual >= 10:
            patterns.append(_pattern('repeated_reported_network_connections',
                        [ref for ref,_,_ in records],source_ip=key[0], destination_ip=key[1],
                        destination_port=key[2],protocol=key[3],
                        supplied_record_count=len(records),reported_connection_count=actual if actual else None,
                        timestamps_complete=all(t is not None for _,_,t in records)))
    return {'tool':'network_flow_analyze','status':'completed','source':'supplied_case.events',
            'flow_group_count':len(groups),'pattern_count':len(patterns),'patterns':patterns,
            'limitations':'Connection counts may be supplied aggregates. This analyzer cannot infer a time rate without verified timestamps or confirm C2 behavior.'}


def dns_analyze(events):
    """Bounded frequency/NXDOMAIN and label-entropy heuristics; no DGA assertions."""
    groups=defaultdict(list)
    for i, r in _rows(events):
        if _source(r) != 'dns':
            continue
        domain=value(r,'domain','query_name','qname',maxlen=200).lower().rstrip('.')
        if not domain:
            continue
        rcode=value(r,'rcode','response_code','dns_rcode','action',maxlen=24).upper()
        groups[domain].append((_ref(i,r), rcode))
    patterns=[]
    for domain, rows in sorted(groups.items())[:40]:
        nxd=sum(rc in ('NXDOMAIN','3','NAME_ERROR') for _,rc in rows)
        label=domain.split('.')[0]
        counts=Counter(label)
        entropy=round(-sum((n/len(label))*log2(n/len(label)) for n in counts.values()),2) if label else 0
        if nxd or len(rows)>=5 or (len(label)>=18 and entropy>=3.8):
            patterns.append(_pattern('dns_query_pattern_candidate',[r for r,_ in rows],
                domain=domain,query_count=len(rows),nxdomain_count=nxd,
                nxdomain_ratio=round(nxd/len(rows),3),
                first_label_entropy=entropy))
    return {'tool':'dns_analyze','status':'completed','source':'supplied_case.events',
            'domain_count':len(groups),'pattern_count':len(patterns),'patterns':patterns,
            'limitations':'Counts/entropy are heuristics on supplied DNS events, not evidence of DGA, tunneling, or compromise.'}


def security_control_correlate(events):
    """WAF/IDS/IPS/FW candidate links: src+dst+port with bounded time window."""
    allowed={'waf','ids','ips','firewall'}
    groups=defaultdict(list)
    for i, r in _rows(events):
        source=_source(r)
        if source not in allowed:
            continue
        src=value(r,'source_ip','src_ip','client_ip',maxlen=80)
        dst=value(r,'destination_ip','dst_ip',maxlen=80)
        port=value(r,'destination_port','dst_port',maxlen=6)
        if not src or not dst:  # shared source alone is insufficient
            continue
        groups[(src,dst,port)].append({'ref':_ref(i,r),'sensor':source,
            'action':value(r,'action','verdict',maxlen=40),'time':_time(r)})
    patterns=[]
    for (src,dst,port),rows in sorted(groups.items())[:40]:
        kinds={r['sensor'] for r in rows}
        if len(kinds)<2:
            continue
        complete=all(r['time'] is not None for r in rows)
        if complete and (max(r['time'] for r in rows)-min(r['time'] for r in rows)).total_seconds()>300:
            continue
        patterns.append(_pattern('cross_control_tuple_overlap',
             [r['ref'] for r in rows],source_ip=src,destination_ip=dst,destination_port=port,
             source_types=sorted(kinds),actions=dict(Counter(r['action'] or 'unknown' for r in rows)),
             timing_verified=complete,match_basis='src_dst_port_and_time' if complete else 'src_dst_port_only'))
    return {'tool':'security_control_correlate','status':'completed','source':'supplied_case.events',
            'pattern_count':len(patterns),'patterns':patterns,
            'limitations':'Sensor data is not independent attestation of exploit success. When timestamps are absent, tuple overlap is a weak candidate only; NAT/proxy reuse can mislead.'}
