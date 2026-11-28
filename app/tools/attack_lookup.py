"""Read-only ATT&CK lookup from an explicitly imported local MITRE STIX 2.1 snapshot.

Never queries the network from the running SOC service. Dataset provenance and missing
items are made explicit. No prompt or user input becomes a path/URL.
"""
import json
import re
from pathlib import Path

TECHNIQUE_ID = re.compile(r'^T\d{4}(?:\.\d{3})?$')
MAX_LOOKUPS = 8


def normalize_ids(values):
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_LOOKUPS:
        raise ValueError('1-8 explicit attack_techniques are required')
    found = []
    for entry in values:
        if not isinstance(entry, str) or not TECHNIQUE_ID.fullmatch(entry):
            raise ValueError('Technique IDs must match T#### or T####.###')
        if entry not in found:
            found.append(entry)
    return found


def data_path(data_dir: Path) -> Path:
    return data_dir / 'attack' / 'enterprise-techniques.json'


def catalog_status(data_dir: Path):
    path = data_path(data_dir)
    if not path.is_file():
        return {'available': False, 'status': 'not_installed', 'technique_count': 0,
                'note': 'Run scripts/sync_attack.py with official STIX data; runtime never downloads it.'}
    try:
        if path.stat().st_size > 7_000_000:
            raise ValueError('Normalized catalog exceeds 7MB')
        payload = json.loads(path.read_text(encoding='utf-8'))
        techniques = payload['techniques']
        if not isinstance(techniques, dict) or len(techniques) > 10000:
            raise ValueError('Invalid catalog format')
        return {'available': True, 'status': 'loaded', 'technique_count': len(techniques),
                'declared_version': str(payload['declared_version']),
                'upstream_sha256': str(payload['upstream_sha256']),
                'provenance': str(payload['provenance'])}
    except (OSError, ValueError, KeyError, TypeError) as ex:
        return {'available': False, 'status': 'invalid_catalog', 'technique_count': 0,
                'error_type': type(ex).__name__}


def lookup(data_dir: Path, technique_ids):
    ids = normalize_ids(technique_ids)
    status = catalog_status(data_dir)
    if not status['available']:
        return {'status': 'unavailable', 'tool': 'attack_lookup', 'source': 'local_stix',
                'catalog': status, 'found': [], 'missing': ids}
    payload = json.loads(data_path(data_dir).read_text(encoding='utf-8'))
    entries = payload['techniques']
    found = [dict(entries[x], technique_id=x) for x in ids if x in entries]
    return {'status': 'completed', 'tool': 'attack_lookup', 'source': 'Local imported ATT&CK-format STIX 2.1',
            'catalog': status, 'found': found, 'missing': [x for x in ids if x not in entries],
            'limitations': 'Technique metadata is not evidence that this technique occurred. Mappings require analyst validation.'}


def compile_stix(source: dict, declared_version: str, upstream_sha256: str, provenance='user_supplied_stix'):
    if not isinstance(source, dict) or source.get('type') != 'bundle' or not isinstance(source.get('objects'), list):
        raise ValueError('Expected STIX 2.1 bundle')
    found = {}
    for obj in source['objects']:
        if not isinstance(obj, dict) or obj.get('type') != 'attack-pattern' or obj.get('revoked') or obj.get('x_mitre_deprecated'):
            continue
        refs = obj.get('external_references', [])
        match = next((r for r in refs if isinstance(r, dict) and
                      r.get('source_name') == 'mitre-attack' and
                      isinstance(r.get('external_id'), str) and TECHNIQUE_ID.fullmatch(r['external_id'])), None)
        if not match:
            continue
        tid = match['external_id']
        phases = obj.get('kill_chain_phases') or []
        found[tid] = {'name': str(obj.get('name', ''))[:250],
                      'description': str(obj.get('description', ''))[:1100],
                      'tactics': sorted({str(p.get('phase_name', ''))[:90] for p in phases
                                         if isinstance(p, dict) and p.get('kill_chain_name') == 'mitre-attack'}),
                      'url': str(match.get('url', ''))[:200],
                      'modified': str(obj.get('modified', ''))[:40],
                      'subtechnique': bool(obj.get('x_mitre_is_subtechnique'))}
    if not found:
        raise ValueError('No valid ATT&CK techniques found in STIX bundle')
    return {'schema_version': 1, 'declared_version': declared_version,
            'upstream_sha256': upstream_sha256, 'provenance': provenance,
            'techniques': dict(sorted(found.items()))}


def list_techniques(data_dir: Path, query: str = '', tactic: str = '', limit: int = 50, offset: int = 0):
    """Search the imported offline snapshot. Response is bounded and contains no LLM calls."""
    status = catalog_status(data_dir)
    if not status['available']:
        return {'catalog': status, 'total': 0, 'offset': offset, 'limit': limit, 'tactics': [], 'items': []}
    entries = json.loads(data_path(data_dir).read_text(encoding='utf-8'))['techniques']
    if not isinstance(entries, dict):
        raise ValueError('Invalid ATT&CK catalog')
    tactics = sorted({t for entry in entries.values() for t in entry.get('tactics', []) if isinstance(t, str)})
    needle = query.strip().casefold()
    matched = []
    for tid, entry in sorted(entries.items()):
        if not TECHNIQUE_ID.fullmatch(tid) or not isinstance(entry, dict):
            continue
        if tactic and tactic not in entry.get('tactics', []):
            continue
        if needle and needle not in (tid + ' ' + str(entry.get('name', '')) + ' ' + str(entry.get('description', ''))).casefold():
            continue
        matched.append((tid, entry))
    items = [{'technique_id': tid, 'name': entry.get('name',''),
              'description': entry.get('description',''), 'tactics': entry.get('tactics',[]),
              'modified': entry.get('modified',''), 'subtechnique': entry.get('subtechnique',False)}
             for tid, entry in matched[offset:offset+limit]]
    return {'catalog': status, 'total': len(matched), 'offset': offset, 'limit': limit,
            'tactics': tactics, 'items': items}
