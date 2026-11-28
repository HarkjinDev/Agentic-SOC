"""Evidence-gated ATT&CK hypothesis mappings.

Catalog membership verifies only that a technique exists; it NEVER establishes
that the behavior occurred. Automated mapping is deliberately conservative:
known behaviors have explicit rules and any other model-proposed technique must
also have been independently supplied in the case for analyst consideration.
All access is local; no model or Internet queries are performed here.
"""
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from ..tools.attack_lookup import catalog_status, data_path, TECHNIQUE_ID

WEB_ATTACK_PATTERN = re.compile(
    r'(?:\.\./|%2e%2e|%252e|/etc/passwd|/proc/self/|union(?:\s|\+|%20)+select|'
    r'<script\b|%3cscript|\$\{jndi:|/bin/sh|cmd(?:=|%3d)|;\s*(?:cat|id|whoami)\b)',
    re.I,
)
RESERVED_SUFFIX = ('.invalid', '.test', '.example', '.localhost')


@lru_cache(maxsize=8)
def _read_catalog(path_string, mtime_ns, size):
    """Cache an immutable snapshot by path and file identity, not case input."""
    payload = json.loads(Path(path_string).read_text(encoding='utf-8'))
    return payload.get('techniques', {})


def _catalog(data_dir):
    status = catalog_status(Path(data_dir))
    if not status['available']:
        return {}, status
    path = data_path(Path(data_dir))
    stat = path.stat()
    return _read_catalog(str(path), stat.st_mtime_ns, stat.st_size), status


def _case_events(event, evidence_refs):
    selected = set(evidence_refs)
    rows = event.get('events', [])
    if not isinstance(rows, list):
        return []
    return [r for i, r in enumerate(rows[:100]) if isinstance(r, dict)
            and str(r.get('id') or f'event-{i+1}') in selected]


def _source(row):
    return str(row.get('source_type') or row.get('log_source') or '').lower()


def _ip(row):
    return str(row.get('source_ip') or row.get('src_ip') or row.get('ip') or '').casefold().strip()


def _account(row):
    return str(row.get('user') or row.get('target_user') or row.get('account') or '').casefold().strip()


def _event_id(row):
    try:
        return int(row.get('event_id'))
    except (TypeError, ValueError, OverflowError):
        return None


def _auth_guessing(rows):
    counts = {}
    for rec in rows:
        if _event_id(rec) != 4625:
            continue
        key = (_account(rec), _ip(rec))
        if all(key):
            counts[key] = counts.get(key, 0) + 1
    return any(n >= 2 for n in counts.values())



def _spray_candidate(rows):
    """Three distinct account failures from one IP in <=15 minutes.

    Cited raw events only; report potential password-spraying *pattern*, never
    attacker identity, successful credential guessing or account compromise.
    """
    grouped = defaultdict(list)
    for r in rows:
        if _event_id(r) != 4625 or not _ip(r) or not _account(r):
            continue
        try:
            dt = datetime.fromisoformat(str(r.get('timestamp') or '').replace('Z','+00:00'))
            if dt.tzinfo is None: continue
            dt = dt.astimezone(timezone.utc)
        except (ValueError,TypeError,OverflowError):
            continue
        grouped[_ip(r)].append((dt,_account(r)))
    for attempts in grouped.values():
        attempts.sort()
        for i,(start,_) in enumerate(attempts):
            accounts={account for dt,account in attempts[i:] if 0 <= (dt-start).total_seconds() <= 900}
            if len(accounts) >= 3:
                return True
    return False


def _web_exploit_signal(event, rows, refs):
    # A generic WAF alert such as 'Suspicious path' is not sufficient.
    for row in rows:
        if _source(row) not in ('web', 'waf', 'http', 'nginx', 'apache', 'proxy'):
            continue
        raw = ' '.join(str(row.get(field, ''))[:1000] for field in
                       ('uri', 'request_uri', 'path', 'url', 'http_request', 'payload'))
        if WEB_ATTACK_PATTERN.search(raw):
            return True
    raw_log = event.get('raw_log')
    if not isinstance(raw_log, str):
        return False
    lines = raw_log[:65000].splitlines()[:200]
    # The exact cited line must contain the pattern; an unrelated malicious
    # request in the same case cannot confer T1190 on a benign Finding.
    for ref in refs:
        matched = re.fullmatch(r'log-line-(\d+)', str(ref))
        if matched:
            idx = int(matched.group(1)) - 1
            if 0 <= idx < len(lines) and WEB_ATTACK_PATTERN.search(lines[idx]):
                return True
    return False


def _dns_correlated_c2(rows):
    dns = [r for r in rows if _source(r) == 'dns' and _ip(r)]
    sensors = [r for r in rows if _source(r) in ('edr','ids','ips','waf','firewall')
               and _ip(r) and re.search(r'\b(?:c2|command.and.control|beacon)\b',
                                        str(r.get('rule_name') or r.get('signature') or ''), re.I)]
    return any(_ip(a) == _ip(b) for a in dns for b in sensors)


def _candidate_dga(rows):
    domains = {}
    for row in rows:
        if _source(row) != 'dns' or not _ip(row):
            continue
        domain = str(row.get('domain') or row.get('query_name') or row.get('qname') or '').lower().rstrip('.')
        if any(domain.endswith(s) for s in RESERVED_SUFFIX):
            continue
        if domain:
            domains.setdefault(_ip(row), set()).add(domain)
    return _dns_correlated_c2(rows) and any(len(x) >= 3 for x in domains.values())


def _powershell_execution(rows):
    return any((_event_id(r) in (4688, 1) or _source(r) == 'edr')
               and 'powershell' in str(r.get('process_name') or r.get('new_process_name') or r.get('image') or '').lower()
               for r in rows)


def _image_basename(row):
    """Only an allowlisted process-create image, not arbitrary case narrative."""
    name = str(row.get('image') or row.get('process_name') or
               row.get('new_process_name') or '')[:500].replace('\\', '/').rsplit('/', 1)[-1]
    return name.casefold()


def _windows_command_shell(rows):
    """A reported cmd.exe *creation*, not proof of adversarial shell use."""
    return any((_event_id(row) in (1, 4688) or _source(row) == 'edr')
               and _source(row) in ('sysmon', 'windows', 'windows-security', 'edr', 'security')
               and _image_basename(row) == 'cmd.exe' for row in rows)


def derive_attack_candidates(event, finding, data_dir):
    """Derive tightly scoped, review-only ATT&CK candidates from cited input facts.

    LLMs often return attack_techniques=[]; that is not the same as a
    completed catalog assessment.  Only source-event behavior can initiate
    a hypothesis here. No interpretation from title, source IP alone,
    generic alert rule names or Case narrative. No external requests.
    """
    catalog, status = _catalog(data_dir)
    if not status['available']:
        return [], 'catalog_unavailable'
    refs = finding.get('evidence_refs') or []
    rows = _case_events(event, refs)
    if not rows and not any(re.fullmatch(r'log-line-\d+', str(ref)) for ref in refs):
        return [], 'no_cited_structured_events'
    proposed = []
    def propose(tid, reason):
        if tid in catalog and tid not in {item['id'] for item in proposed}:
            proposed.append({'id': tid, 'basis': reason, 'level': 'behavioral_hypothesis'})
    if _windows_command_shell(rows):
        propose('T1059.003', 'A cited process-creation event reports cmd.exe; commands and malicious intent are unverified')
    if _powershell_execution(rows):
        propose('T1059.001', 'A cited process-creation event reports PowerShell; commands and malicious intent are unverified')
    if _spray_candidate(rows):
        propose('T1110.003', 'Three or more distinct accounts report authentication failures from one IP within 15 minutes; spraying and attack success remain unverified')
    if _auth_guessing(rows):
        propose('T1110', 'At least two reported authentication failures share the same account and source IP; guessing is unverified')
    if _web_exploit_signal(event, rows, refs):
        propose('T1190', 'A cited HTTP request contains a concrete exploitation-pattern indicator; exploitation success is unverified')
    if _dns_correlated_c2(rows):
        propose('T1071.004', 'Cited DNS telemetry and an independent C2-labelled sensor share a source; C2 is unverified')
    if _candidate_dga(rows):
        propose('T1568.002', 'Multiple distinct domains and separate C2-labelled telemetry; DGA is unverified')
    if proposed:
        return proposed[:8], 'observable_behavior_candidate'
    if any(_source(row) in ('waf', 'ids', 'ips', 'firewall', 'fw') for row in rows):
        return [], 'generic_security_control_alerts_without_specific_attack_behavior'
    if any(_source(row) == 'dns' for row in rows):
        return [], 'dns_queries_without_independent_c2_evidence'
    return [], 'no_technique_specific_behavior_observed'


def evaluate_attack_mappings(event, finding, data_dir):
    """Return (accepted, rejected, catalog status); never mutate the input.

    A curated verifier avoids treating ATT&CK existence or shared tactics as
    evidence of an attack. Unknown technique semantics are fail-closed unless
    supplied explicitly by the operator in case metadata (still a hypothesis).
    """
    catalog, status = _catalog(data_dir)
    refs = finding.get('evidence_refs') or []
    rows = _case_events(event, refs)
    supplied = event.get('attack_techniques', [])
    supplied = set(supplied) if isinstance(supplied, list) else set()
    accepted, rejected = [], []
    for technique in finding.get('attack_techniques', [])[:8]:
        if not isinstance(technique, str) or not TECHNIQUE_ID.fullmatch(technique):
            rejected.append({'id': str(technique)[:25], 'reason': 'invalid_format'})
            continue
        if technique not in catalog:
            rejected.append({'id': technique, 'reason': 'catalog_missing_or_unavailable'})
            continue
        if technique == 'T1059.003':
            supported = _windows_command_shell(rows)
        elif technique == 'T1110.003':
            supported = _spray_candidate(rows)
        elif technique in ('T1110', 'T1110.001'):
            supported = _auth_guessing(rows)
        elif technique == 'T1190':
            supported = _web_exploit_signal(event, rows, refs)
        elif technique == 'T1071.004':
            supported = _dns_correlated_c2(rows)
        elif technique == 'T1568.002':
            supported = _candidate_dga(rows)
        elif technique in ('T1059', 'T1059.001'):
            supported = _powershell_execution(rows)
        elif technique == 'T1078':
            # Authentication success alone never establishes adversary use.
            supported = False
        else:
            # Other IDs cannot be auto-asserted without a verifier. An explicit
            # case-supplied mapping is retained as an *operator hypothesis*.
            supported = technique in supplied and bool(refs)
        if supported:
            if technique not in accepted:
                accepted.append(technique)
        else:
            rejected.append({'id': technique, 'reason': 'insufficient_behavioral_evidence'})
    # A very small, verifiable correction: if the model copied T1190 into an
    # authentication-only Finding, replace it with a *low-confidence hypothesis*
    # of T1110 when two same-identity failures are actually in the cited events.
    # Do not invent T1110 when the model simply declined to make any mapping.
    wrong_web_id = any(x['id'] == 'T1190' for x in rejected)
    auth_title = bool(re.search(r'\b(authentication|logon|login|credential|account)\b',
                                str(finding.get('title','')), re.I))
    if (wrong_web_id and auth_title and _auth_guessing(rows) and 'T1110' in catalog
            and not _web_exploit_signal(event, rows, refs) and 'T1110' not in accepted):
        accepted.append('T1110')
    return accepted, rejected, status


def _reported_control_mix(event, refs):
    rows = _case_events(event, refs)
    types = {str(r.get('source_type') or r.get('log_source') or '').lower() for r in rows}
    return bool(types & {'waf', 'ids', 'ips'} and types & {'firewall', 'fw'})


def calibrate_finding_claim(finding, event):
    """Remove unsupported certainty while preserving original evidence refs."""
    proposal = dict(finding)
    name = str(proposal.get('title', '')).lower()
    refs = proposal.get('evidence_refs', [])
    rows = _case_events(event, refs)
    # A firewall permit and WAF block from the same tuple can be separate
    # requests, so stronger wording about unified enforcement is unsupported.
    # Enforce this even when the title avoids the literal phrase 'bypass'.
    control_titles = ('control', 'perimeter', 'firewall allow', 'security alert',
                      'cross-control', 'cross control')
    control_actions = ('decision', 'discrepanc', 'inconsisten', 'action', 'allow',
                       'sequence', 'outcome', 'policy', 'uncorrelated', 'anomal')
    if (_reported_control_mix(event, refs)
            and any(w in name for w in control_titles)
            and any(w in name for w in control_actions)):
        proposal.update(title='Possible security-control disposition inconsistency',
                        severity='low', confidence='low',
                        rationale=('The supplied WAF/IDS and firewall event reports share a traffic tuple '
                                   'but may describe different requests or paths. These observations '
                                   'do not establish WAF bypass, HTTP delivery, a unified-enforcement '
                                   'failure, or exploitation success. Verify request/session IDs, '
                                   'network path and HTTP outcomes before any policy-gap conclusion.'))
    # A Sysmon event can report a process relationship but never establishes
    # independently verified host truth or malicious execution by itself.
    if 'verified process lineage' in name or 'confirmed process lineage' in name:
        proposal['title'] = 'Reported process lineage (source unverified)'
        proposal['confidence'] = 'low'
        proposal['rationale'] = ('Supplied process telemetry reports a parent-child relationship; '
                                 'confirm process GUID linkage, command line and endpoint context '
                                 'before attributing intent. Source authenticity was not verified.')
    # A DLP classification *label* and a missing approval record do not
    # independently prove that restricted file content was disclosed or that
    # the upload was unauthorized. Keep confirmed/unconfirmed scopes separate.
    if ('unapproved' in name or 'unauthorized' in name) and not any(
            qualifier in name for qualifier in ('potential', 'possible', 'suspected', 'unverified')):
        sources = {_source(row) for row in rows}
        if sources.intersection({'proxy', 'casb'}) and sources.intersection({'dlp'}):
            proposal['title'] = 'Reported external upload with DLP alert (approval unverified)'
            proposal['confidence'] = 'low'
            proposal['rationale'] = ('Supplied Proxy/CASB counters and DLP policy labels report an upload with '
                                     'a potentially restricted-data classification. A missing approval record '
                                     'does not prove unauthorized activity, and neither received file content '
                                     'nor disclosure was independently verified. Review request, DLP provenance '
                                     'and business approval with the responsible analyst.')
    if ('policy bypass' in name or 'security control bypass' in name) and not _web_exploit_signal(event, rows, refs):
        proposal['title'] = 'Possible security-control disposition inconsistency'
        proposal['severity'] = 'low'
        proposal['confidence'] = 'low'
        proposal['rationale'] = ('WAF/IDS alert and firewall allow outcomes may involve different requests; '
                                 'the supplied events do not establish WAF bypass, HTTP delivery, or exploit success.')
    if (('non-malicious' in name or 'benign' in name) and 'nxdomain' in name):
        proposal['title'] = 'Observed NXDOMAIN requests (benign cause unverified)'
        proposal['confidence'] = 'low'
        proposal['rationale'] = ('NXDOMAIN queries to reserved or nonexistent domains were observed. '
                                 'Test traffic or misconfiguration is plausible, but source-process context is unavailable.')
    return proposal



def mapping_confidence_assessments(event, finding, accepted, inferred):
    """Epistemic status of a mapping, separate from Finding severity/confidence.

    A trusted process-create event can substantiate the *observation* of a shell
    process, but cannot establish an ATT&CK adversary's use of that process.
    Every entry is tentative and must be reviewed by an analyst. No ML scoring.
    """
    auto_ids = {str(item.get('id')) for item in (inferred or []) if isinstance(item, dict)}
    rows = _case_events(event, finding.get('evidence_refs') or [])
    output = []
    for tid in accepted[:8]:
        if tid in {'T1059.003', 'T1059.001'}:
            observation = 'reported_process_creation'
            limitation = 'Process creation does not demonstrate adversarial commands or malicious intent.'
        elif tid == 'T1110.003':
            observation = 'time_bounded_multi_account_auth_failures'
            limitation = 'Reported multi-account failures support a spraying-pattern hypothesis but neither shared IP attribution nor account takeover is verified.'
        elif tid in {'T1110', 'T1110.001'}:
            observation = 'repeated_authentication_failures'
            limitation = 'Authentication failures do not establish malicious guessing or compromise.'
        elif tid == 'T1190':
            observation = 'http_exploitation_pattern_indicator'
            limitation = 'A pattern match does not demonstrate exploitation or application compromise.'
        elif tid in {'T1071.004','T1568.002'}:
            observation = 'correlated_dns_pattern_candidate'
            limitation = 'DNS patterns and alert names do not establish actual command-and-control.'
        else:
            observation = 'operator_supplied_mapping_candidate'
            limitation = 'Catalog validity and operator input do not establish attacker behavior.'
        output.append({
            'id': tid,
            'status': 'tentative_behavioral_hypothesis',
            'mapping_confidence': 'low',
            'adversarial_use': 'not_verified',
            'observed_indicator': observation,
            'origin': 'backend_derived' if tid in auto_ids else 'model_or_operator_proposed',
            'supporting_event_count': len(rows),
            'limitations': limitation,
        })
    return output
