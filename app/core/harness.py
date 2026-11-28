"""Backend-owned read-only tool execution boundary.

An LLM can propose a tool *name* and a reason only. It cannot supply raw
commands, URLs, paths, credentials or an alternative IOC. All tool arguments
come from the immutable case payload and an explicit per-run consent flag.
"""
from uuid import uuid4
import time

from .db import utcnow, to_json
from ..tools.log_tools import log_parse, web_log_analyze, web_log_analyze_parsed
from ..tools.ioc_lookup import lookup_iocs
from ..tools.auth_tools import windows_auth_analyze, windows_process_correlate
from ..tools.telemetry import correlate_multisource
from ..tools.advanced_analysis import (
    security_event_triage, windows_auth_timeline, web_attack_sequence,
    endpoint_process_analyze, network_flow_analyze, dns_analyze,
    security_control_correlate, _source, _event_id, _time,
)
from ..tools.sigma_validate import sigma_validate, dependency_available
from ..tools.portfolio_scenarios import identity_access_review, exfil_transfer_review, password_spray_review
from .analysis_ledger import persist_preflight_facts
from .planning import evidence_inventory
from ..tools.sigma_lint import sigma_lint
from ..tools.attack_lookup import lookup as attack_lookup, catalog_status, normalize_ids

# The model is not allowed to extend these lists or invoke native Docker Agent tools.
ROLE_TOOLS = {
    'L1': frozenset({'web_log_analyze', 'windows_auth_analyze', 'security_event_triage'}),
    'L2': frozenset({'web_log_analyze', 'windows_auth_analyze',
        'windows_process_correlate', 'multisource_correlate', 'attack_lookup', 'ioc_lookup',
        'windows_auth_timeline', 'web_attack_sequence', 'endpoint_process_analyze',
        'network_flow_analyze', 'dns_analyze', 'security_control_correlate',
        'identity_access_review', 'exfil_transfer_review', 'password_spray_review'}),
    'L3': frozenset({'attack_lookup', 'sigma_lint', 'multisource_correlate', 'sigma_validate'}),
}
# Only backend-owned, data-only descriptions are shown to the model.
TOOL_CONTRACTS = {
    'web_log_analyze':'HTTP raw_log pattern triage, no exploit confirmation',
    'windows_auth_analyze':'4624/4625 input-list pattern only, no timestamp guarantee',
    'security_event_triage':'classify/count supported structured security event types',
    'windows_auth_timeline':'4624/4625 timestamps; chronology only with timezone-aware time fields',
    'web_attack_sequence':'group web access suspicious requests by source IP, not confirmed sessions',
    'endpoint_process_analyze':'4688, Sysmon 1, EDR process metadata and tentative lineage',
    'network_flow_analyze':'supplied flow tuples/aggregate connection counts only',
    'dns_analyze':'supplied DNS query frequency, NXDOMAIN, candidate entropy heuristic',
    'security_control_correlate':'WAF IDS IPS FW source+destination+port candidate overlap',
    'identity_access_review':'supplied VPN/Windows/endpoint identity timeline; shared identity is not proven',
    'exfil_transfer_review':'supplied proxy upload, EDR, DLP and approval context; exfiltration not proven',
    'password_spray_review':'multi-account 4625 windows from a shared IP, time-bounded; success not compromise',
    'windows_process_correlate':'reported Windows auth to process candidate by account/host',
    'multisource_correlate':'reported shared source IP among independent sensors only',
    'attack_lookup':'local imported ATT&CK catalog lookup',
    'sigma_lint':'Sigma YAML structure only',
    'sigma_validate':'pySigma parsing and condition checks only, no SIEM conversion',
    'ioc_lookup':'explicit opt-in external VirusTotal lookup of supplied IOC only',
}

AVAILABLE_TOOLS = frozenset().union(*ROLE_TOOLS.values())


def self_policy_block(agent, name, event):
    """Data-only suggestion filter. Harness.policy still makes final decision."""
    if name == 'endpoint_process_analyze':
        rows = event.get('events', [])
        return not any((_event_id(r) in (4688, 1) or _source(r) == 'edr') and
                       any(r.get(k) for k in ('process_name','new_process_name','image','Image'))
                       for r in rows[:100] if isinstance(r, dict))
    return False


class Harness:
    """One registry / policy enforcement point for explicitly requested tools."""

    def __init__(self, db):
        self.db = db
        self.attack_data_dir = db.path.parent

    @staticmethod
    def role_policy_suggestions(agent, event, already_executed, expanded=True):
        """Safe deterministic fallback when a role has not requested an analyzer.

        This is explicitly labelled POLICY_ASSISTED, never claimed to be a
        model decision. The same authorization gate still runs afterward.
        """
        events = event.get('events') if isinstance(event.get('events'), list) else []
        events = [x for x in events[:100] if isinstance(x, dict)]
        sources = {_source(x) for x in events}
        ids = {_event_id(x) for x in events}
        wanted = []
        if agent == 'L1':
            if isinstance(event.get('raw_log'), str) and event['raw_log'].strip():
                wanted.append('web_log_analyze')
            if {4624, 4625} & ids:
                wanted.append('windows_auth_analyze')
            if expanded and events and not wanted:
                wanted.append('security_event_triage')
        if agent == 'L2':
            # Portfolio-case baseline tools precede generic cross-source overlap.
            # Their execution still requires independent Harness.policy authorization.
            if any(_source(x)=='vpn' for x in events) and any(_event_id(x)==4624 for x in events) and event.get('category')=='identity':
                wanted.append('identity_access_review')
            if any(_source(x) in ('proxy','casb') and x.get('bytes_uploaded') for x in events) and event.get('category')=='exfiltration':
                wanted.append('exfil_transfer_review')
            if event.get('category')=='authentication' and len({str(x.get('user') or x.get('account') or '') for x in events if _event_id(x)==4625})>=3:
                wanted.append('password_spray_review')
            # Preserve v0.7.7 baseline behavior and cost. New specialized tools
            # are available to model-request; policy-assisted fallback is only
            # used when the legacy baseline does not already apply.
            if 4688 in ids:
                wanted.append('windows_process_correlate')
            if len(sources) >= 2:
                wanted.append('multisource_correlate')
            if expanded and not wanted:
                if ({4624,4625} & ids) and any(_time(x) is not None for x in events if _event_id(x) in (4624,4625)):
                    wanted.append('windows_auth_timeline')
                if 'edr' in sources or 'sysmon' in sources:
                    wanted.append('endpoint_process_analyze')
                if 'dns' in sources:
                    wanted.append('dns_analyze')
                if 'netflow' in sources or any(x.get('connection_count') for x in events):
                    wanted.append('network_flow_analyze')
                # web_attack_sequence and security_control_correlate remain
                # model-requested to prevent duplicate L1/L2 default work.
        return [{'name': name, 'reason': 'Role policy-assisted baseline analyzer'}
                for name in wanted if name not in already_executed and not self_policy_block(agent, name, event)][:2]

    def policy(self, agent, name, event, ioc_approved):
        if name == 'log_parse':
            return 'normalizer_owned_tool'
        if name not in AVAILABLE_TOOLS:
            return 'unknown_tool'
        if name not in ROLE_TOOLS.get(agent, ()):
            return 'role_not_allowed'
        if name in ('web_log_analyze', 'web_attack_sequence'):
            if not isinstance(event.get('raw_log'), str) or not event['raw_log'].strip():
                return 'no_source_log'
        structured = {'windows_auth_analyze', 'windows_process_correlate', 'multisource_correlate',
                      'security_event_triage', 'windows_auth_timeline', 'endpoint_process_analyze',
                      'network_flow_analyze', 'dns_analyze', 'security_control_correlate',
                      'identity_access_review', 'exfil_transfer_review', 'password_spray_review'}
        if name in structured:
            events = event.get('events')
            if not isinstance(events, list) or not any(isinstance(e, dict) for e in events[:100]):
                return 'no_structured_events'
            rows = [r for r in events[:100] if isinstance(r, dict)]
            ids = {_event_id(r) for r in rows}
            sources = {_source(r) for r in rows}
            if name == 'identity_access_review' and not ({'vpn'} <= sources and any(_event_id(r)==4624 for r in rows)):
                return 'no_vpn_and_windows_success_events'
            if name == 'exfil_transfer_review' and not (sources & {'proxy','casb'} and any(r.get('bytes_uploaded') for r in rows)):
                return 'no_reported_upload_context'
            if name == 'password_spray_review' and len({str(r.get('user') or r.get('account') or '').casefold() for r in rows if _event_id(r)==4625}) < 3:
                return 'no_multi_account_failed_auth'
            if name in ('windows_auth_analyze','windows_auth_timeline') and not ({4624,4625} & ids):
                return 'no_windows_auth_events'
            if name == 'windows_process_correlate' and 4688 not in ids:
                return 'no_windows_process_events'
            if name == 'endpoint_process_analyze' and self_policy_block(agent, name, event):
                return 'no_process_telemetry'
            if name == 'multisource_correlate' and not evidence_inventory(event)['has_independent_sensor']:
                return 'insufficient_independent_sources'
            if name == 'security_event_triage' and not (sources & {'windows','edr','waf','ids','ips','firewall','sysmon','netflow','dns','linux','proxy','vpn','mfa','iam','dlp','casb'}):
                return 'no_supported_security_events'
            if name == 'network_flow_analyze' and not any(
                 _source(r) in ('netflow','firewall','proxy') and
                 (r.get('src_ip') or r.get('source_ip')) and (r.get('dst_ip') or r.get('destination_ip'))
                 for r in rows):
                return 'no_network_flow_tuples'
            if name == 'dns_analyze' and 'dns' not in sources:
                return 'no_dns_events'
            if name == 'security_control_correlate':
                control_sources = {x for x in sources if x in ('waf','ids','ips','firewall')}
                if len(control_sources) < 2:
                    return 'insufficient_security_control_sources'
                if not any((r.get('src_ip') or r.get('source_ip')) and
                           (r.get('dst_ip') or r.get('destination_ip')) for r in rows):
                    return 'no_security_control_tuples'
        if name in ('sigma_lint','sigma_validate'):
            if not isinstance(event.get('sigma_rule'), str) or not event['sigma_rule'].strip():
                return 'no_sigma_rule'
            if name == 'sigma_validate' and not dependency_available():
                return 'pysigma_dependency_unavailable'
        if name == 'attack_lookup':
            try:
                normalize_ids(event.get('attack_techniques'))
            except ValueError:
                return 'no_valid_attack_techniques'
            if not catalog_status(self.attack_data_dir)['available']:
                return 'attack_data_unavailable'
        if name == 'ioc_lookup':
            if not ioc_approved:
                return 'external_lookup_not_approved'
            if not isinstance(event.get('iocs'), list) or not event['iocs']:
                return 'no_explicit_iocs'
        return None

    def tool_availability(self, agent, event, existing=None, ioc_approved=False):
        """Expose a read-only *feasibility* inventory; never elevate permissions."""
        existing = existing or {}
        return {'available': sorted(name for name in ROLE_TOOLS.get(agent, ())
                                    if name not in existing and not self.policy(agent,name,event,ioc_approved)),
                'unavailable': {name: 'already_executed' if name in existing else self.policy(agent,name,event,ioc_approved)
                                for name in sorted(ROLE_TOOLS.get(agent, ()))
                                if name in existing or self.policy(agent,name,event,ioc_approved)}}

    async def execute_requests(self, *, case_id, run_id, agent, requests, event, ioc_approved=False, existing=None):
        """Execute at most two proposals once; preserve denials and evidence provenance."""
        if len(requests) > 2:
            raise ValueError('Harness tool request limit is two per agent')
        results = {}
        existing = existing or {}
        for request in requests:
            name = request.name if hasattr(request, 'name') else request.get('name', '')
            reason = request.reason if hasattr(request, 'reason') else request.get('reason', '')
            # Reject malformed input as a denied request, rather than ever interpreting it.
            if not isinstance(name, str) or len(name) > 64 or not isinstance(reason, str):
                name, reason = 'invalid_request', ''
            reason = reason[:240]
            denial = self.policy(agent, name, event, ioc_approved)
            if name in existing or name in results:
                denial = 'already_executed'
            if denial:
                self.db.emit(run_id, case_id, 'tool_denied',
                             {'tool': name[:64], 'reason': denial, 'requested_reason': reason}, agent)
                self.db.execute(
                    'INSERT INTO tool_runs(run_id,agent,tool_name,status,result,error,created_at) VALUES(?,?,?,?,?,?,?)',
                    (run_id, agent, name[:64], 'denied', None, denial, utcnow()))
                if denial != 'already_executed':
                    results[name] = {'status': 'denied', 'tool': name, 'reason': denial}
                continue
            tool_clock = time.monotonic()
            self.db.emit(run_id, case_id, 'tool_authorized',
                         {'tool': name, 'reason': reason, 'policy': 'read_only_from_case_payload'}, agent)
            self.db.emit(run_id, case_id, 'tool_started', {'tool': name, 'source': 'agent_request'}, agent)
            try:
                if name == 'web_log_analyze':
                    parsed = existing.get('log_parse', {})
                    output = (web_log_analyze_parsed(parsed)
                              if parsed.get('status') == 'completed'
                              else web_log_analyze(event['raw_log']))
                elif name == 'windows_auth_analyze':
                    output = windows_auth_analyze(event['events'][:100])
                elif name == 'windows_process_correlate':
                    output = windows_process_correlate(event['events'][:100])
                elif name == 'multisource_correlate':
                    output = correlate_multisource(event['events'][:100])
                elif name == 'security_event_triage':
                    output = security_event_triage(event['events'])
                elif name == 'windows_auth_timeline':
                    output = windows_auth_timeline(event['events'])
                elif name == 'web_attack_sequence':
                    output = web_attack_sequence(event['raw_log'])
                elif name == 'endpoint_process_analyze':
                    output = endpoint_process_analyze(event['events'])
                elif name == 'network_flow_analyze':
                    output = network_flow_analyze(event['events'])
                elif name == 'dns_analyze':
                    output = dns_analyze(event['events'])
                elif name == 'security_control_correlate':
                    output = security_control_correlate(event['events'])
                elif name == 'identity_access_review':
                    output = identity_access_review(event['events'])
                elif name == 'exfil_transfer_review':
                    output = exfil_transfer_review(event['events'])
                elif name == 'password_spray_review':
                    output = password_spray_review(event['events'])
                elif name == 'sigma_validate':
                    output = sigma_validate(event['sigma_rule'])
                elif name == 'sigma_lint':
                    output = sigma_lint(event['sigma_rule'])
                elif name == 'attack_lookup':
                    output = attack_lookup(self.attack_data_dir, event['attack_techniques'])
                elif name == 'ioc_lookup':
                    # lookup_iocs applies additional strict public-IP/domain/hash validation,
                    # fixed VirusTotal endpoint, API key separation and per-call limits.
                    output = await lookup_iocs(event['iocs'])
                else:
                    raise RuntimeError('Internal tool registry error')
                status = str(output.get('status', 'unknown'))
                # Fact is a provenance record of the *tool output*, not evidence of compromise.
                fact_id = 'fact-' + uuid4().hex[:16]
                fact_summary = {'tool': name, 'status': status,
                                'source': output.get('source', 'supplied_case'),
                                'result_summary': self.safe_summary(name, output),
                                'caveat': 'Tool execution does not prove compromise or exploitation.'}
                self.db.execute(
                    'INSERT INTO facts(id,run_id,case_id,agent,tool_name,status,fact,created_at) VALUES(?,?,?,?,?,?,?,?)',
                    (fact_id, run_id, case_id, agent, name, status, to_json(fact_summary), utcnow()))
                self.db.emit(run_id, case_id, 'fact_recorded',
                             {'fact_id': fact_id, 'tool': name, 'status': status}, agent)
                output = {**output, 'fact_ids': [fact_id]}
                if name == 'web_log_analyze' and existing.get('log_parse', {}).get('status') == 'completed':
                    # Amend normalized event Fact signals after the L1/L2-owned
                    # analyzer runs; stable evidence IDs and ingestion ownership stay.
                    persist_preflight_facts(self.db, run_id, case_id,
                                             {'log_parse': existing['log_parse'],
                                              'web_log_analyze': output}, agent=agent)
                # No external credential or user-supplied raw log in the trace.
                self.db.execute(
                    'INSERT INTO tool_runs(run_id,agent,tool_name,status,result,error,created_at) VALUES(?,?,?,?,?,?,?)',
                    (run_id, agent, name, status, to_json(self.safe_summary(name, output))[:30000], None, utcnow()))
                self.db.emit(run_id, case_id, 'tool_completed',
                             {'tool': name, 'status': status, 'fact_ids': [fact_id],
                              'summary': self.safe_summary(name, output)}, agent)
                results[name] = output
            except Exception as ex:
                # Never expose API keys, raw HTTP response bodies or internal secrets.
                err = type(ex).__name__
                self.db.execute(
                    'INSERT INTO tool_runs(run_id,agent,tool_name,status,result,error,created_at) VALUES(?,?,?,?,?,?,?)',
                    (run_id, agent, name, 'failed', None, err, utcnow()))
                self.db.emit(run_id, case_id, 'tool_failed', {'tool': name, 'error_type': err}, agent)
                results[name] = {'tool': name, 'status': 'failed', 'error_type': err}
            finally:
                duration = int((time.monotonic() - tool_clock) * 1000)
                self.db.execute('INSERT INTO tool_timings(run_id,agent,tool_name,elapsed_ms,created_at) VALUES(?,?,?,?,?)',
                                (run_id, agent, name, duration, utcnow()))
        return results

    @staticmethod
    def safe_summary(name, output):
        """Small bounded provenance summaries; never store full event artifacts."""
        if name == 'log_parse':
            return {'parsed_count': output.get('parsed_count'), 'total_lines': output.get('total_lines'),
                    'unparsed_count': len(output.get('unparsed', []))}
        if name == 'web_log_analyze':
            return {'parsed_count': output.get('parsed_count'),
                    'matched_count': len(output.get('matched', [])),
                    'status_counts': output.get('status_counts', {})}
        if name in ('windows_auth_analyze', 'windows_process_correlate', 'multisource_correlate'):
            return {'status': output.get('status'), 'pattern_count': output.get('pattern_count'),
                    'pattern_evidence_refs': [x.get('evidence_refs', [])[:12]
                                              for x in output.get('patterns', [])[:8]],
                    'limitations': str(output.get('limitations', ''))[:200]}
        if name in ('security_event_triage','windows_auth_timeline','web_attack_sequence',
                    'endpoint_process_analyze','network_flow_analyze','dns_analyze',
                    'security_control_correlate','identity_access_review',
                    'exfil_transfer_review','password_spray_review'):
            return {'status': output.get('status'), 'processed_count': output.get('processed_count',
                    output.get('supported_event_count', output.get('parsed_count'))),
                    'pattern_count': output.get('pattern_count', 0),
                    'pattern_evidence_refs': [p.get('evidence_refs', [])[:12]
                                              for p in output.get('patterns', [])[:8]],
                    'limitations': str(output.get('limitations', ''))[:220]}
        if name == 'sigma_validate':
            return {'mode': output.get('mode'), 'status': output.get('status'),
                    'rule_count': output.get('rule_count', 0),
                    'errors': [str(x)[:160] for x in output.get('errors', [])[:8]],
                    'limitations':str(output.get('limitations',''))[:200]}
        if name == 'sigma_lint':
            return {'mode': output.get('mode'), 'status': output.get('status'),
                    'errors': [str(x)[:200] for x in output.get('errors', [])[:8]]}
        if name == 'attack_lookup':
            return {'status': output.get('status'),
                    'found_count': len(output.get('found', [])),
                    'missing': output.get('missing', []),
                    'declared_version': output.get('catalog', {}).get('declared_version')}
        if name == 'ioc_lookup':
            return {'status': output.get('status'), 'source': output.get('source'),
                    'result_count': len(output.get('results', []))}
        return {'status': str(output.get('status', 'unknown'))[:40]}
