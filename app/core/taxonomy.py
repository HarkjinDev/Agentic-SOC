"""ENISA RSIT incident classes + FIRST CSIRT Services Framework v2.1 capability vocabulary.

These official class/subtype labels are mapped to conservative, local detection hints.
The rules and L1/L2/L3 assignments are PROJECT heuristics, not statements by
ENISA or FIRST. No unverified incident is silently promoted to confirmed.
"""
import re
from typing import Any

TAXONOMY_VERSION = 'ENISA-RSIT-v1003'
CAPABILITY_VERSION = 'FIRST-CSIRT-SF-2.1 / AI-SOC-level-map-v1'

ENISA_CLASSES = {
    'Abusive Content': ('Spam', 'Harmful Speech', '(Child) Sexual Exploitation/Sexual/Violent Content'),
    'Malicious Code': ('Infected System', 'C2 Server', 'Malware Distribution', 'Malware Configuration'),
    'Information Gathering': ('Scanning', 'Sniffing', 'Social Engineering'),
    'Intrusion Attempts': ('Exploitation of Known Vulnerabilities', 'Login Attempts', 'New Attack Signature'),
    'Intrusions': ('Privileged Account Compromise', 'Unprivileged Account Compromise', 'Application Compromise', 'System Compromise', 'Burglary'),
    'Availability': ('Denial of Service', 'Distributed Denial of Service', 'Misconfiguration', 'Sabotage', 'Outage'),
    'Information Content Security': ('Unauthorised Access to Information', 'Unauthorised Modification of Information', 'Data Loss', 'Leak of Confidential Information'),
    'Fraud': ('Unauthorised Use of Resources', 'Copyright', 'Masquerade', 'Phishing'),
    'Vulnerable': ('Weak Cryptography', 'DDoS Amplifier', 'Potentially Unwanted Accessible Services', 'Information disclosure', 'Vulnerable System'),
    'Other': ('Uncategorised', 'Undetermined'),
    'Test': ('Test',),
}
assert len(ENISA_CLASSES) == 11 and sum(len(v) for v in ENISA_CLASSES.values()) == 39

# FIRST capability labels and citations. The role allocation is AI-SOC-specific.
FIRST_CAPABILITIES = {
    'L1': {
        'event-qualification': ('5.2.2', ('triage', 'alert validation', 'qualification', 'true positive', 'false positive', 'event analysis')),
        'event-correlation': ('5.2.1', ('event correlation', 'alert grouping', 'deduplication', 'related events')),
        'incident-intake-triage': ('6.1.2', ('incident triage', 'initial assessment', 'categorization', 'prioritization', 'escalation')),
        'context-enrichment': ('5.1.3', ('context enrichment', 'asset criticality', 'indicator extraction', 'identity context')),
    },
    'L2': {
        'evidence-collection': ('6.2.2', ('evidence collection', 'information collection', 'source validation', 'log retrieval')),
        'root-cause': ('6.2.4', ('root cause analysis', 'attack vector', 'exploitation validation', 'underlying weakness')),
        'incident-correlation': ('6.2.5', ('cross-incident correlation', 'correlation', 'multi-source analysis', 'multisource', 'event timeline', 'pattern linkage')),
        'specialized-investigation': ('6.2.3', ('detailed analysis', 'hypothesis validation', 'specialist investigation', 'investigation coordination')),
        'scope-priority-refinement': ('6.2.1', ('impact assessment', 'scope assessment', 'incident prioritization', 'confidence reassessment')),
    },
    'L3': {
        'threat-hunting': ('8.2.2', ('threat hunting', 'proactive detection', 'hunting hypothesis', 'anomaly search')),
        'artifact-surface': ('6.3.1', ('artifact analysis', 'hash analysis', 'signature comparison', 'file metadata')),
        'reverse-engineering': ('6.3.2', ('reverse engineering', 'static analysis', 'disassembly', 'malware analysis')),
        'dynamic-analysis': ('6.3.3', ('dynamic analysis', 'malware sandbox', 'behavior analysis', 'execution trace')),
        'comparative-analysis': ('6.3.4', ('malware family comparison', 'variant analysis', 'behavioral clustering')),
        'detection-engineering': ('5.1.2', ('detection engineering', 'detection rule', 'detection use case', 'sigma', 'yara', 'rule validation')),
        'reporting': ('8.3.2', ('incident reporting', 'incident report', 'remediation recommendation', 'evidence-based reporting')),
    },
}

INCIDENT_TERMS = {
    'Abusive Content': ('spam', 'email abuse', 'unsolicited mail', 'content moderation'),
    'Malicious Code': ('malware', 'ransomware', 'c2', 'payload', 'sandbox', 'reverse engineering'),
    'Information Gathering': ('scanning', 'enumeration', 'reconnaissance', 'sniffing', 'port scan'),
    'Intrusion Attempts': ('intrusion', 'exploit', 'web application security', 'brute force', 'authentication', 'attack'),
    'Intrusions': ('forensics', 'compromise', 'endpoint investigation', 'account takeover'),
    'Availability': ('ddos', 'dos', 'service outage', 'traffic anomaly'),
    'Information Content Security': ('data leak', 'data loss', 'information disclosure', 'data access'),
    'Fraud': ('phishing', 'impersonation', 'credential harvesting', 'email security'),
    'Vulnerable': ('vulnerability', 'exposure', 'configuration audit', 'weak encryption'),
    'Other': ('soc', 'incident', 'security', 'general triage'),
    'Test': ('simulation', 'test event', 'synthetic telemetry'),
}
DOMAIN_TERMS = {
    'web': ('web', 'http', 'waf', 'nginx', 'apache', 'application log'),
    'identity': ('identity', 'authentication', 'windows event', 'login', 'account'),
    'endpoint': ('endpoint', 'edr', 'windows', 'process', 'powershell', 'host'),
    'network': ('network', 'firewall', 'ids', 'ips', 'dns', 'proxy', 'netflow'),
    'email': ('email', 'mail', 'phishing', 'mta'),
    'cloud': ('cloud', 'aws', 'azure', 'gcp'),
    'application': ('application', 'server', 'api'),
    'data': ('data', 'database', 'exfiltration'),
    'physical': ('physical', 'facility'),
}
BEHAVIOR_TERMS = {
    'path-traversal': ('path traversal', 'directory traversal', 'lfi', 'web log'),
    'sqli': ('sql injection', 'sqli', 'web security'),
    'xss': ('xss', 'cross site scripting', 'web security'),
    'auth-bruteforce': ('brute force', 'password spraying', 'login attempts', 'authentication'),
    'auth-failure-pattern': ('authentication', 'failed login', 'login attempts', 'identity', 'windows event'),
    'malware-behavior': ('malware', 'malicious process', 'endpoint'),
    'c2-beaconing': ('c2', 'command and control', 'beacon'),
    'reconnaissance': ('reconnaissance', 'scanning', 'enumeration'),
    'data-transfer': ('data leakage', 'data exfiltration', 'network'),
}

SOURCE_DOMAINS = {
    'waf':'web', 'nginx':'web', 'apache':'web', 'http':'web', 'web':'web',
    'windows_event':'identity', 'windows security':'identity', 'authentication':'identity',
    'edr':'endpoint', 'endpoint':'endpoint', 'ossec':'endpoint', 'sysmon':'endpoint',
    'firewall':'network', 'fw':'network', 'ids':'network', 'ips':'network', 'dns':'network',
    'netflow':'network', 'proxy':'network', 'suricata':'network', 'snort':'network',
    'mail':'email', 'email':'email', 'mta':'email', 'cloud':'cloud',
}


# Targeted synonym patterns for all RSIT subtypes. These are PROJECT heuristics
# and do not replace incident-handler evidence review or CSIRT classification.
SUBTYPE_CUES = {
    ('Abusive Content','Spam'): (r'\bspam\b', r'bulk unsolicited'),
    ('Abusive Content','Harmful Speech'): (r'harassment', r'harmful speech', r'threatening message'),
    ('Abusive Content','(Child) Sexual Exploitation/Sexual/Violent Content'): (r'violent content', r'child exploitation', r'illicit sexual content'),
    ('Malicious Code','Infected System'): (r'malware infection confirmed', r'infected system', r'ransomware executed', r'known infected host'),
    ('Malicious Code','C2 Server'): (r'c2 server', r'command.and.control server', r'c2 infrastructure'),
    ('Malicious Code','Malware Distribution'): (r'malware distribution', r'malware delivery', r'payload hosting'),
    ('Malicious Code','Malware Configuration'): (r'malware configuration', r'malware config hosting'),
    ('Information Gathering','Scanning'): (r'port scan', r'network scanning', r'\breconnaissance scan\b'),
    ('Information Gathering','Sniffing'): (r'packet sniff', r'network sniffing', r'credential sniffing'),
    ('Information Gathering','Social Engineering'): (r'social engineering', r'pretexting', r'elicitation'),
    ('Intrusion Attempts','Exploitation of Known Vulnerabilities'): (r'exploit attempt.*cve-', r'cve-\d{4}-\d{4,}.*exploit'),
    ('Intrusion Attempts','Login Attempts'): (r'password spraying', r'brute[ -]?force login', r'credential stuffing'),
    ('Intrusion Attempts','New Attack Signature'): (r'novel exploit signature', r'new attack signature', r'unknown exploit signature'),
    ('Intrusions','Privileged Account Compromise'): (r'privileged account compromise', r'administrator account takeover', r'admin account hijack'),
    ('Intrusions','Unprivileged Account Compromise'): (r'unprivileged account compromise', r'user account takeover'),
    ('Intrusions','Application Compromise'): (r'application compromise', r'web app takeover'),
    ('Intrusions','System Compromise'): (r'system compromise', r'host takeover', r'confirmed remote command execution'),
    ('Intrusions','Burglary'): (r'physical break.in', r'datacenter burglary', r'physical intrusion'),
    ('Availability','Denial of Service'): (r'\bdenial.of.service\b', r'\bdos attack\b'),
    ('Availability','Distributed Denial of Service'): (r'\bddos\b', r'distributed denial.of.service'),
    ('Availability','Misconfiguration'): (r'availability misconfiguration', r'service configuration failure'),
    ('Availability','Sabotage'): (r'deliberate service sabotage', r'intentional service disruption'),
    ('Availability','Outage'): (r'\boutage\b', r'service unavailable', r'extended downtime'),
    ('Information Content Security','Unauthorised Access to Information'): (r'confirmed unauthorized (?:information|data) access', r'illicit data read'),
    ('Information Content Security','Unauthorised Modification of Information'): (r'unauthorized data modification', r'data tampering confirmed', r'website defacement'),
    ('Information Content Security','Data Loss'): (r'\bdata loss\b', r'confirmed missing data', r'unauthorized data deletion'),
    ('Information Content Security','Leak of Confidential Information'): (r'confirmed data leak', r'confidential information disclosed', r'verified data exfiltration'),
    ('Fraud','Unauthorised Use of Resources'): (r'unauthorized resource use', r'cryptojacking', r'resource misuse'),
    ('Fraud','Copyright'): (r'copyright infringement', r'unlicensed software distribution', r'warez'),
    ('Fraud','Masquerade'): (r'\bmasquerade\b', r'identity impersonation', r'brand spoofing'),
    ('Fraud','Phishing'): (r'\bphishing\b', r'credential harvesting', r'fake login page'),
    ('Vulnerable','Weak Cryptography'): (r'weak cipher', r'weak cryptography', r'insecure tls'),
    ('Vulnerable','DDoS Amplifier'): (r'ddos amplifier', r'open resolver', r'ntp amplification'),
    ('Vulnerable','Potentially Unwanted Accessible Services'): (r'exposed telnet', r'exposed rdp', r'unwanted accessible service'),
    ('Vulnerable','Information disclosure'): (r'exposed configuration', r'unprotected sensitive endpoint', r'sensitive file exposure'),
    ('Vulnerable','Vulnerable System'): (r'unpatched system', r'known vulnerable system', r'exposed cve-', r'vulnerable software'),
    ('Other','Uncategorised'): (r'\buncategorised\b', r'out.of.taxonomy'),
    ('Other','Undetermined'): (r'\bundetermined\b', r'insufficient evidence', r'unknown event type'),
    ('Test','Test'): (r'\bsynthetic event\b', r'\blab exercise\b', r'\btest event\b'),
}
assert set(SUBTYPE_CUES) == {(cls, sub) for cls, subs in ENISA_CLASSES.items() for sub in subs}


def _matches(text: str, expressions: tuple[str, ...]) -> bool:
    return any(re.search(expr, text, re.I) is not None for expr in expressions)


def _bounded_text(event: dict) -> tuple[str, str, list[dict]]:
    # Metadata is useful for classification but never confirms compromise.
    meta = ' '.join(str(event.get(key, ''))[:300] for key in ('category', 'title', 'source', 'note')).lower()
    events = [row for row in (event.get('events') or [])[:100] if isinstance(row, dict)] if isinstance(event.get('events'), list) else []
    lines = str(event.get('raw_log', ''))[:14000].lower() if isinstance(event.get('raw_log'), str) else ''
    for row in events:
        lines += ' ' + ' '.join(str(row.get(key, ''))[:200] for key in (
            'event_id', 'source_type', 'log_source', 'product_type', 'action', 'verdict',
            'rule_name', 'signature', 'query_name', 'process_name', 'new_process_name'))
    return meta, lines[:30000].lower(), events


def classify_event(event: dict) -> dict[str, Any]:
    """Conservative, multi-axis ENISA classification. Ambiguity => Undetermined.

    Distinguishes ATTEMPT from successful compromise; telemetry types never
    become incident categories. Inputs are case observations, not authoritative
    proof; classification is always an analytical hypothesis.
    """
    if not isinstance(event, dict):
        raise ValueError('Case must be an object')
    meta, observations, rows = _bounded_text(event)
    total = meta + ' ' + observations
    sources: set[str] = set()
    domains: set[str] = set()
    for item in [str(event.get('source', ''))[:120], str(event.get('category', ''))[:120]] + [
        str(row.get(k, ''))[:120] for row in rows for k in ('source_type','log_source','product_type')
    ]:
        if not item:
            continue
        low = item.lower().strip()
        if low != str(event.get('category','')).lower().strip() or low == str(event.get('source','')).lower().strip():
            sources.add(low[:80])
        for token, domain in SOURCE_DOMAINS.items():
            if re.search(r'(?<![a-z])' + re.escape(token) + r'(?![a-z])', low):
                domains.add(domain)
    event_ids = [str(row.get('event_id', '')) for row in rows]
    if any(x in ('4624', '4625', '4768', '4769', '4776') for x in event_ids):
        domains.add('identity')
    if '4688' in event_ids:
        domains.add('endpoint')
    if _matches(total, (r'http[/ ]', r'\bget\s+/', r'\bpost\s+/', r'/download\?', r'\bnginx\b', r'\bwaf\b')):
        domains.add('web')
    behaviors: set[str] = set()
    signals: list[tuple[int, str, str | None, str]] = []
    def signal(priority, cls, subtype=None, behavior=None):
        signals.append((priority, cls, subtype, behavior or ''))
        if behavior:
            behaviors.add(behavior)
    if event.get('is_test') is True or _matches(meta, (r'\bsynthetic event\b', r'\blab exercise\b', r'\btest event\b')):
        signal(100, 'Test', 'Test')
    # Explicit, recognizable indicators. HTTP status never proves access.
    if _matches(total, (r'(?:\.\./|%2e%2e%2f|%2e%2e/|%252e%252e)', r'\bpath[ -]?traversal\b', r'\blfi\b')):
        signal(73, 'Intrusion Attempts', None, 'path-traversal')
        domains.add('web')
    if _matches(total, (r'\bunion\s+(?:all\s+)?select\b', r'\bsql injection\b', r'\bsqli\b')):
        signal(73, 'Intrusion Attempts', None, 'sqli'); domains.add('web')
    if _matches(total, (r'<script\b', r'%3cscript', r'cross[ -]site scripting', r'\bxss\b')):
        signal(73, 'Intrusion Attempts', None, 'xss'); domains.add('web')
    known_cve = re.search(r'\bCVE-\d{4}-\d{4,}\b', total, re.I)
    if known_cve and _matches(total, (r'\bexploit(?:ation|ed)?\b', r'\battack\b', r'\binjection\b')):
        signal(78, 'Intrusion Attempts', 'Exploitation of Known Vulnerabilities')
    failure_count = sum(str(row.get('event_id')) == '4625' for row in rows)
    if failure_count >= 2:
        # Repeated 4625 is an observed pattern, not proof of brute force.
        signal(75, 'Intrusion Attempts', 'Login Attempts', 'auth-failure-pattern')
        domains.add('identity')
    if _matches(total, (r'brute[ -]?force', r'password spray', r'credential stuff', r'authentication attack')):
        signal(75, 'Intrusion Attempts', 'Login Attempts', 'auth-bruteforce')
        domains.add('identity')
    if _matches(total, (r'\bport[ -]?scan', r'\bnetwork[ -]?scan', r'\bscanning\b', r'\breconnaissance\b', r'\benumerat(?:ion|e)\b')):
        signal(60, 'Information Gathering', 'Scanning', 'reconnaissance')
    if _matches(total, (r'\bpacket sniff', r'\beavesdropping\b', r'\bsniffing\b')):
        signal(60, 'Information Gathering', 'Sniffing')
    if _matches(total, (r'\bsocial engineering\b', r'\bpretexting\b')):
        signal(60, 'Information Gathering', 'Social Engineering')
    if _matches(total, (r'\bphishing\b', r'credential harvesting', r'fake login page', r'fraudulent login')):
        signal(76, 'Fraud', 'Phishing'); domains.add('email')
    elif _matches(total, (r'\bspam\b', r'bulk email', r'unsolicited mail')):
        signal(60, 'Abusive Content', 'Spam'); domains.add('email')
    if _matches(total, (r'\bransomware\b', r'\bmalware\b', r'\btrojan\b', r'\binfected host\b', r'\bmalicious executable\b')):
        signal(65, 'Malicious Code', None, 'malware-behavior')
        domains.add('endpoint')
    if _matches(total, (r'\bc2\b', r'command and control', r'\bbeaconing\b', r'\bcallback infrastructure\b')):
        signal(67, 'Malicious Code', None, 'c2-beaconing'); domains.add('network')
    if _matches(total, (r'\bmalware distribution\b', r'\bmalicious download\b')):
        signal(74, 'Malicious Code', 'Malware Distribution')
    if _matches(total, (r'\bddos\b', r'distributed denial.of.service')):
        signal(76, 'Availability', 'Distributed Denial of Service'); domains.add('network')
    elif _matches(total, (r'\bdenial.of.service\b', r'\bservice flood\b', r'resource exhaustion')):
        signal(66, 'Availability', 'Denial of Service'); domains.add('network')
    elif _matches(total, (r'\boutage\b', r'service unavailability', r'\bdowntime\b')):
        signal(60, 'Availability', 'Outage')
    if _matches(total, (r'confirmed data leak', r'\bexfiltration\b', r'confidential disclosure', r'\bdata leakage\b')):
        signal(70, 'Information Content Security', None, 'data-transfer'); domains.add('data')
    if _matches(total, (r'\bunpatched\b', r'\bexposed service\b', r'\bvulnerable system\b', r'\bweak cipher\b')):
        signal(58, 'Vulnerable', None)
    if _matches(total, (r'\bconfirmed compromise\b', r'\baccount takeover\b', r'\bhost compromise\b')):
        signal(69, 'Intrusions', None)
    # All 39 ENISA subtypes have a controlled vocabulary in the catalog.
    # Narrow high-confidence phrases below add coverage beyond the frequent
    # SOC cases above, without assuming the incident was successfully proven.
    for (cls, subtype), patterns in SUBTYPE_CUES.items():
        if cls == 'Test' and not (event.get('is_test') is True or _matches(meta, patterns)):
            continue
        if cls == 'Intrusion Attempts' and subtype == 'Exploitation of Known Vulnerabilities' and not known_cve:
            continue
        if _matches(total, patterns):
            signal(72, cls, subtype)
    # Weak markers (an event ID alone, or a category string such as 'web')
    # are not enough for a security incident classification.
    signals.sort(key=lambda x: -x[0])
    if signals:
        _, incident_class, subtype, _ = signals[0]
        state = 'suspected' if incident_class != 'Test' else 'undetermined'
    else:
        incident_class, subtype, state = 'Other', 'Undetermined', 'undetermined'
    evidence_ids = [str(r.get('id') or f'event-{i+1}')[:100] for i, r in enumerate(rows[:40])]
    # For raw-log-only cases, preserve the caller's generated log-line evidence IDs.
    if not evidence_ids and isinstance(event.get('raw_log'), str):
        evidence_ids = [f'log-line-{i+1}' for i, line in enumerate(event['raw_log'].splitlines()[:30]) if line.strip()]
    return {
        'incident_class': incident_class, 'incident_subtype': subtype, 'assessment_state': state,
        'telemetry_domains': sorted(domains), 'source_types': sorted(sources)[:20],
        'observed_behaviors': sorted(behaviors), 'evidence_refs': evidence_ids[:40],
        'taxonomy_version': TAXONOMY_VERSION, 'capability_version': CAPABILITY_VERSION,
        'classification_method': 'conservative_rules',
    }
