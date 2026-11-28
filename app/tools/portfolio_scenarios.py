"""Portfolio SOC scenarios: bounded, offline, read-only correlation of supplied events.

The three source scenarios originate in the user's Agentic SOC architecture document:
CASE-IDENTITY-001, CASE-EXFIL-002, CASE-AUTH-003. These functions identify
*reported observations and possible relationships*, never actual compromise,
file exfiltration, credential theft, or an approved response.
"""
from collections import defaultdict
from datetime import timedelta
from .advanced_analysis import _rows, _ref, _time, _event_id, _source, _pattern
from .telemetry import value


def _rows_of(events, sources):
    return [(i, r) for i, r in _rows(events) if _source(r) in sources]


def _account(r):
    return value(r, 'user', 'account', 'target_user').casefold()


def _source_ip(r):
    return value(r, 'source_ip', 'src_ip', 'ip', maxlen=80)


def _bounded_number(r, key):
    try:
        n = int(r.get(key, 0))
        return n if 0 <= n <= 10**15 else 0
    except (ValueError, TypeError, OverflowError):
        return 0


def identity_access_review(events):
    """Account/VPN/remote-access/process time candidate, not session attribution."""
    rows = _rows(events)
    vpn = [(i,r) for i,r in rows if _source(r) == 'vpn' and _account(r) and _source_ip(r)]
    auth = [(i,r) for i,r in rows if _event_id(r) == 4624 and _account(r) and _source_ip(r)]
    patterns = []
    for vi, v in vpn:
        if value(v, 'action', 'result').lower() not in ('success', 'allowed', 'connected'):
            continue
        for ai, a in auth:
            if _account(a) != _account(v) or _source_ip(a) != _source_ip(v):
                continue
            tv, ta = _time(v), _time(a)
            if tv is None or ta is None or not (0 <= (ta - tv).total_seconds() <= 3600):
                continue
            refs = [_ref(vi,v), _ref(ai,a)]
            correlated_process = [
                _ref(pi,p) for pi,p in rows
                if _source(p) in ('edr','sysmon','windows') and
                value(p,'host','target_host') == value(a,'host','target_host') and
                _time(p) is not None and 0 <= (_time(p)-ta).total_seconds() <= 3600
                and bool(value(p,'process_name','image','new_process_name'))
            ]
            refs.extend(correlated_process[:6])
            mfa = [
                {'evidence_id':_ref(mi,m), 'result':value(m,'action','result',maxlen=32)}
                for mi,m in rows if _source(m) == 'mfa' and _account(m)==_account(v)
            ]
            patterns.append(_pattern('reported_vpn_auth_endpoint_sequence', refs,
                account=_account(v), source_ip=_source_ip(v),
                target_host=value(a, 'host','target_host'),
                logon_type=value(a,'logon_type',maxlen=6),
                reported_process_refs=correlated_process[:6],
                mfa_reports=mfa[:5],
                session_identity_verified=False,
                approved_admin_activity_verified=False,
                elapsed_seconds=int((ta-tv).total_seconds())))
    return {'tool':'identity_access_review','status':'completed','source':'supplied_case.events',
        'processed_count':len(rows),'pattern_count':len(patterns), 'patterns':patterns[:12],
        'limitations':'Shared account/IP and ordered reports do not prove the same authenticated session, credential theft, lateral movement, or malicious command execution. Validate session IDs, MFA, device identity and approved work records.'}


def exfil_transfer_review(events):
    """Transfer context cross-check; byte counts never establish file disclosure."""
    rows = _rows(events)
    uploads = [(i,r) for i,r in rows if _source(r) in ('proxy','casb')
               and value(r,'action','operation').casefold() in ('upload','file_upload','put','post')]
    patterns=[]
    seen_uploads={}
    for i, u in uploads:
        host = value(u,'host','hostname')
        account = _account(u)
        domain = value(u,'domain','destination_domain',maxlen=160)
        size = _bounded_number(u, 'bytes_uploaded')
        if not (host and domain and size):
            continue
        # Proxy and CASB may report the SAME transaction: do not count two
        # independent exfiltration candidates. Group only within five minutes.
        key=(host, account, domain, size)
        stamp=_time(u)
        if key in seen_uploads and stamp is not None:
            prev_stamp=seen_uploads[key]
            if prev_stamp is not None and abs((stamp-prev_stamp).total_seconds()) <= 300:
                continue
        seen_uploads[key]=stamp
        correlated=[]
        for j,r in rows:
            if i==j: continue
            src = _source(r)
            if src not in ('netflow','edr','dlp','casb','approval'): continue
            # One explicit join key is necessary; do not correlate by timestamp alone.
            record_host = value(r,'host','hostname')
            record_user = _account(r)
            same_host = host == record_host
            same_user = bool(account and account == record_user)
            if record_host and host != record_host: continue
            if record_user and account and account != record_user: continue
            same_domain = domain == value(r,'domain','destination_domain',maxlen=160)
            # Cloud destinations are shared: domain-only matches are insufficient.
            if not (same_host or same_user): continue
            # When this record has a destination domain, a mismatched domain
            # does not belong to this particular upload.
            record_domain = value(r,'domain','destination_domain',maxlen=160)
            if record_domain and not same_domain: continue
            tu,tr = _time(u),_time(r)
            if tu is None or tr is None or abs((tr-tu).total_seconds()) > 1800: continue
            correlated.append({'ref':_ref(j,r),'type':src,'action':value(r,'action','result','operation',maxlen=48)})
        dlp=[x['ref'] for x in correlated if x['type']=='dlp']
        files=[x['ref'] for x in correlated if x['type']=='edr']
        approvals=[x['ref'] for x in correlated if x['type']=='approval']
        patterns.append(_pattern('reported_external_upload_with_context',[_ref(i,u)]+[x['ref'] for x in correlated],
            host=host, account=account, destination_domain=domain,
            reported_uploaded_bytes=size, dlp_evidence_refs=dlp[:6],
            process_evidence_refs=files[:6], approval_record_refs=approvals[:6],
            approval_verdict='not_independently_verified',
            sensitive_content_verified=False, remote_object_receipt_verified=False))
    return {'tool':'exfil_transfer_review','status':'completed','source':'supplied_case.events',
        'processed_count':len(rows),'pattern_count':len(patterns),'patterns':patterns[:12],
        'limitations':'Proxy/CASB upload counters, DLP classifications and process events are reported claims, not proof of which files reached a destination. Approval records are not authoritative without owner confirmation. No file content is inspected.'}


def password_spray_review(events):
    """Distinct accounts failing from one IP; success != confirmed account takeover."""
    groups=defaultdict(list)
    rows=_rows(events)
    for i,r in rows:
        if _event_id(r)==4625 and _account(r) and _source_ip(r):
            groups[_source_ip(r)].append((i,r))
    patterns=[]
    for ip,attempts in sorted(groups.items()):
        # Do not let one malformed timestamp invalidate other valid records.
        by_time=[(_time(r), i, r) for i,r in attempts]
        by_time=[x for x in by_time if x[0] is not None]
        by_time.sort(key=lambda x:x[0])
        # Sliding 15-min window, avoid conflating failures separated by days.
        winner=None
        for start in range(len(by_time)):
            group=[x for x in by_time[start:] if 0 <= (x[0]-by_time[start][0]).total_seconds() <= 900]
            if len({_account(r) for _,_,r in group}) >= 3 and (winner is None or len(group)>len(winner)):
                winner=group
        if not winner: continue
        affected=sorted({_account(r) for _,_,r in winner})
        failures=[_ref(i,r) for _,i,r in winner]
        t0,t1=winner[0][0],winner[-1][0]
        successes=[]
        for si,s in rows:
            if _event_id(s)==4624 and _source_ip(s)==ip and _account(s) in affected:
                ts=_time(s)
                if ts is not None and t0 <= ts <= t1 + timedelta(minutes=30):
                    successes.append({'account':_account(s),'evidence_id':_ref(si,s)})
        mfa=[{'account':_account(m),'evidence_id':_ref(mi,m),
              'result':value(m,'action','result',maxlen=32)}
              for mi,m in rows if _source(m)=='mfa' and _account(m) in affected]
        patterns.append(_pattern('multi_account_auth_failures_candidate_spray',
            failures+[x['evidence_id'] for x in successes]+[x['evidence_id'] for x in mfa],
            source_ip=ip, distinct_failed_accounts=len(affected),
            failed_accounts=affected[:30], failure_count=len(failures),
            window_seconds=int((t1-t0).total_seconds()),
            related_success_reports=successes[:15], mfa_reports=mfa[:15],
            source_identity_verified=False, auth_success_compromise_verified=False,
            nat_or_shared_proxy_excluded=False))
    return {'tool':'password_spray_review','status':'completed','source':'supplied_case.events',
        'processed_count':len(rows),'pattern_count':len(patterns),'patterns':patterns[:12],
        'limitations':'Multiple failed accounts on one reported source IP support a spraying *candidate*, not attacker identity or account compromise. NAT/proxy, MFA, session IDs, valid success and baseline must be independently checked.'}
