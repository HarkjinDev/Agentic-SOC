import json
import re
from pathlib import Path
import yaml
from .db import DB, utcnow, to_json
from .taxonomy import (classify_event as enisa_classify, FIRST_CAPABILITIES,
                       INCIDENT_TERMS, DOMAIN_TERMS, BEHAVIOR_TERMS,
                       TAXONOMY_VERSION, CAPABILITY_VERSION)

VALID_LEVELS = {'L1', 'L2', 'L3'}
DEFAULTS_VERSION = '0.7.4' # preserve existing operator policy; new v0.7.7 entries insert-only



class SkillRegistry:
    def __init__(self, db: DB, root: Path):
        self.db = db
        self.root = root
        self.skills_dir = root / 'skills'
        self.policy = yaml.safe_load((self.skills_dir / 'policies.yaml').read_text(encoding='utf-8'))['skills']
        self.limit = int(self.policy.get('max_skills_per_agent_call', 3))

    @staticmethod
    def parse_file(path):
        if path.is_symlink() or path.stat().st_size > 1_000_000:
            return None
        text = path.read_text(encoding='utf-8', errors='replace')
        if not text.startswith('---\n'):
            return None
        match = re.search(r'^---\s*$', text[4:], flags=re.M)
        if not match:
            return None
        end = 4 + match.start()
        try:
            metadata = yaml.safe_load(text[4:end])
        except yaml.YAMLError:
            return None
        if not isinstance(metadata, dict):
            return None
        if not metadata.get('name') or not metadata.get('description'):
            return None
        return metadata

    def index(self):
        lock = self.skills_dir / 'upstream' / 'source-lock.json'
        if not lock.is_file():
            lock = self.skills_dir / 'source-lock.json'
        commit = ''
        if lock.exists():
            try:
                commit = json.loads(lock.read_text(encoding='utf-8')).get('commit', '')
            except (ValueError, OSError):
                pass
        records = []
        for source in ('upstream', 'local'):
            base = self.skills_dir / source
            if not base.exists():
                continue
            for path in sorted(base.rglob('SKILL.md')):
                if any(parent.is_symlink() for parent in path.parents if parent != path.anchor):
                    continue
                meta = self.parse_file(path)
                if not meta:
                    continue
                name = str(meta['name'])
                if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}', name):
                    continue
                tags = meta.get('tags', [])
                if not isinstance(tags, list):
                    tags = [str(tags)]
                metadata = meta.get('metadata', {})
                if not isinstance(metadata, dict):
                    metadata = {}
                records.append((name, str(meta['description'])[:2000], to_json(tags),
                                str(meta.get('domain', meta.get('subdomain', ''))),
                                str(meta.get('version', metadata.get('version', ''))),
                                str(path.relative_to(self.root)), source,
                                commit if source == 'upstream' else '', utcnow()))
        with self.db.connect() as conn:
            conn.execute('DELETE FROM skill_catalog')
            for r in records:
                conn.execute('INSERT OR REPLACE INTO skill_catalog VALUES(?,?,?,?,?,?,?,?,?)', r)
            for name, info in self.policy.get('entries', {}).items():
                conn.execute('INSERT OR IGNORE INTO skill_policy VALUES(?,?,?,?)',
                             (name, int(bool(info.get('enabled', False))),
                              to_json(info.get('allowed_levels', [])), utcnow()))
            # One-time default-policy migration for existing v0.7.3 SQLite volumes.
            # A user-modified policy is never overwritten. Audit events record
            # changes initiated in the Skill Library, including toggling a
            # skill back to the previous default.
            baseline = conn.execute('SELECT value FROM settings WHERE key=?',
                                    ('skill_defaults_version',)).fetchone()
            if not baseline:
                edited = set()
                for audit in conn.execute("SELECT detail FROM audit_events WHERE action='skill_policy_changed'"):
                    try:
                        name = json.loads(audit['detail']).get('name')
                        if isinstance(name, str):
                            edited.add(name)
                    except (ValueError, TypeError):
                        continue
                for name, info in self.policy.get('entries', {}).items():
                    if name not in edited:
                        conn.execute('''UPDATE skill_policy SET enabled=?, allowed_levels=?, updated_at=?
                                        WHERE name=?''', (int(bool(info.get('enabled', False))),
                                          to_json(info.get('allowed_levels', [])), utcnow(), name))
                conn.execute('INSERT INTO settings(key,value) VALUES(?,?)',
                             ('skill_defaults_version', DEFAULTS_VERSION))
        return len(records)

    def effective(self, row):
        p = self.db.one('SELECT enabled,allowed_levels FROM skill_policy WHERE name=?', (row['name'],))
        rule = self.policy.get('entries', {}).get(row['name'], {})
        row['enabled'] = bool(p['enabled']) if p else bool(rule.get('enabled', self.policy.get('default_enabled', False)))
        row['allowed_levels'] = json.loads(p['allowed_levels']) if p else rule.get('allowed_levels', [])
        row['tags'] = json.loads(row['tags'])
        return row

    def search(self, query='', level='', enabled=None, limit=100, offset=0):
        if level and level not in VALID_LEVELS:
            return []
        terms = re.findall(r'[\w-]+', query.lower(), flags=re.UNICODE)[:12]
        if terms:
            phrase = ' OR '.join('"' + t.replace('"', '') + '"' for t in terms)
            try:
                rows = self.db.all('''SELECT c.* FROM skill_catalog c JOIN skill_fts f ON c.rowid=f.rowid
                    WHERE skill_fts MATCH ? ORDER BY bm25(skill_fts), c.name LIMIT 2000''', (phrase,))
            except Exception:
                rows = []
        else:
            rows = self.db.all('SELECT * FROM skill_catalog ORDER BY name LIMIT 2000')
        # Apply filters BEFORE offset so pagination works for enabled and agent levels.
        result = []
        for item in rows:
            row = self.effective(item)
            if level and level not in row['allowed_levels']:
                continue
            if enabled is not None and row['enabled'] != enabled:
                continue
            result.append(row)
        return result[offset:offset + limit]

    def get(self, name, include_body=False):
        row = self.db.one('SELECT * FROM skill_catalog WHERE name=?', (name,))
        if not row:
            return None
        row = self.effective(row)
        if include_body:
            p = (self.root / row['relative_path']).resolve()
            allowed = (self.skills_dir / row['source']).resolve()
            if not p.is_relative_to(allowed) or p.name != 'SKILL.md':
                raise ValueError('Invalid skill file path')
            row['body'] = p.read_text(encoding='utf-8', errors='replace')[:16_000]
        return row

    def update_policy(self, name, enabled, levels):
        if not self.get(name):
            return False
        if not set(levels) <= VALID_LEVELS:
            raise ValueError('Invalid levels')
        self.db.execute('INSERT INTO skill_policy(name,enabled,allowed_levels,updated_at) VALUES(?,?,?,?) '
                        'ON CONFLICT(name) DO UPDATE SET enabled=excluded.enabled, '
                        'allowed_levels=excluded.allowed_levels,updated_at=excluded.updated_at',
                        (name, int(enabled), to_json(levels), utcnow()))
        self.db.audit('skill_policy_changed', {'name': name, 'enabled': enabled, 'levels': levels})
        return True

    @staticmethod
    def classify_event(event: dict) -> dict:
        """ENISA multi-axis classification; no single sensor is an incident type."""
        return enisa_classify(event)

    @staticmethod
    def topic_terms(classification: dict | str, level: str) -> tuple[str, ...]:
        """FIRST functional keywords and independent ENISA/domain vocabulary.

        Returns a bounded compatibility vocabulary for API consumers; the
        scoring engine uses the separate axes instead of flat bag-of-words.
        """
        if level not in VALID_LEVELS:
            raise ValueError('Invalid agent level')
        if isinstance(classification, str):
            classification = {'incident_class': classification, 'telemetry_domains': [],
                              'observed_behaviors': []}
        words = []
        for _, (_, aliases) in FIRST_CAPABILITIES[level].items():
            words.extend(aliases)
        words.extend(INCIDENT_TERMS.get(classification.get('incident_class', 'Other'), ()))
        for domain in classification.get('telemetry_domains', []):
            words.extend(DOMAIN_TERMS.get(domain, ()))
        for behavior in classification.get('observed_behaviors', []):
            words.extend(BEHAVIOR_TERMS.get(behavior, ()))
        return tuple(dict.fromkeys(words))

    @staticmethod
    def _matches(text: str, aliases) -> list[str]:
        """Match controlled phrases at word boundaries; no prompt execution."""
        matches = []
        for term in aliases:
            value = str(term).lower().strip()
            if value and re.search(r'(?<![a-z0-9])' + re.escape(value).replace(r'\ ', r'[\s_-]+') +
                                   r'(?![a-z0-9])', text):
                matches.append(value)
        return matches

    def _catalog_candidates(self):
        """One DB fetch each, rather than N+1 lookups across 800+ upstream skills."""
        policies = {x['name']: x for x in self.db.all('SELECT name,enabled,allowed_levels FROM skill_policy')}
        rows = self.db.all('SELECT * FROM skill_catalog ORDER BY name LIMIT 2000')
        output = []
        for item in rows:
            entry = policies.get(item['name'])
            default = self.policy.get('entries', {}).get(item['name'], {})
            item['enabled'] = bool(entry['enabled']) if entry else bool(default.get('enabled', self.policy.get('default_enabled', False)))
            item['allowed_levels'] = json.loads(entry['allowed_levels']) if entry else default.get('allowed_levels', [])
            item['tags'] = json.loads(item['tags'])
            output.append(item)
        return output

    def recommend(self, event: dict, level: str, context: list | None = None) -> list[dict]:
        """ENISA incident * FIRST capability * telemetry * task relevance.

        Scoring is an AI-SOC heuristic, NOT a FIRST or ENISA standardized score.
        Permission is ONLY enforced in authorize(); 'enabled' adds at most a
        small preference, unlike the former +100 override of topical relevance.
        """
        if level not in VALID_LEVELS:
            raise ValueError('Invalid agent level')
        category = self.classify_event(event)
        first = FIRST_CAPABILITIES[level]
        incident = INCIDENT_TERMS.get(category['incident_class'], INCIDENT_TERMS['Other'])
        domain_terms = []
        for domain in category['telemetry_domains']:
            domain_terms.extend(DOMAIN_TERMS.get(domain, ()))
        for behavior in category['observed_behaviors']:
            domain_terms.extend(BEHAVIOR_TERMS.get(behavior, ()))
        # Untrusted model output informs task relevance only; it does not
        # grant permission and is never executed as instructions.
        task_terms = []
        for item in (context or [])[-2:]:
            if isinstance(item, dict):
                for value in (item.get('missing_evidence') or [])[:5]:
                    if isinstance(value, str):
                        task_terms.extend(re.findall(r'[a-z][a-z0-9_-]{2,}', value.lower()[:160])[:8])
                for finding in (item.get('findings') or [])[:3]:
                    if isinstance(finding, dict):
                        task_terms.extend(re.findall(r'[a-z][a-z0-9_-]{2,}', str(finding.get('title', '')).lower()[:160]))
        task_terms = [t for t in task_terms if t not in {'the','and','from','for','with','this','that','more','need','missing','evidence','unknown','log','logs'}][:20]
        physical_sources = {str(e.get('source_type') or e.get('log_source') or e.get('product_type') or '').lower()
                            for e in event.get('events', [])[:100] if isinstance(e,dict)} if isinstance(event.get('events'),list) else set()
        physical_sources.discard('')
        multi_sensor = len(physical_sources) >= 2
        plans = []
        for row in self._catalog_candidates():
            name = row['name']
            # Curated v0.7.7 domain specialists require an observed compatible
            # telemetry domain. Generic framework/default skills remain eligible.
            if name.endswith('-v077'):
                if row.get('domain') != 'general' and (not category['telemetry_domains'] or row.get('domain') not in category['telemetry_domains']):
                    continue
            hay = ' '.join((name.replace('-', ' '), row['description'], row.get('domain', ''),
                            ' '.join(map(str, row['tags'])))).lower().replace('_', ' ')
            matched_cap = [(key, self._matches(hay, aliases)) for key, (_, aliases) in first.items()]
            matched_caps = [(key, matched) for key, matched in matched_cap if matched]
            incident_hits = self._matches(hay, incident)
            domain_hits = self._matches(hay, domain_terms)
            task_hits = self._matches(hay, task_terms)
            # 35 / 25 / 20 / 15 / 5 weighting. Substantial capability match
            # is more important than a generic 'incident' keyword.
            functional = min(35, 15 * len(matched_caps) + 4 * sum(min(len(m),3) for _, m in matched_caps))
            incident_score = min(25, 8 * len(incident_hits))
            domain_score = min(20, 6 * len(domain_hits))
            task_score = min(15, 3 * len(task_hits))
            preferred = 5 if row['enabled'] and level in row['allowed_levels'] else 0
            # A cross-sensor case needs correlation skills before narrow, single-
            # sensor experts. Preserve those experts as secondary options.
            source_focus_penalty = 22 if multi_sensor and name.endswith('-v077') and row.get('domain') not in ('general',) else 0
            score = max(0, functional + incident_score + domain_score + task_score + preferred - source_focus_penalty)
            if score <= 0:
                continue
            # A default skill with no topical match remains a safe policy
            # fallback; it does not automatically outrank a specific skill.
            hint = ','.join(k for k, _ in matched_caps[:3]) or 'no-functional-match'
            plans.append({'name': name, 'score': score,
                          'reason': f'ENISA={category["incident_class"]}; FIRST={hint}; '
                                    f'domain={",".join(category["telemetry_domains"][:3]) or "none"}; '
                                    f'score={score}/100',
                          'breakdown': {'first': functional, 'enisa': incident_score,
                                        'telemetry': domain_score, 'task': task_score,
                                        'preference': preferred, 'source_focus_penalty':source_focus_penalty},
                          'eligible': bool(row['enabled'] and level in row['allowed_levels'])})
        plans.sort(key=lambda row: (-row['score'], row['name']))
        # Critical: an enabled general fallback must remain visible even if
        # many disabled upstream skills are more topical.
        available = [r for r in plans if r['eligible'] and
                     (r['breakdown']['first'] + r['breakdown']['enisa'] +
                      r['breakdown']['telemetry'] + r['breakdown']['task']) >= 12]
        # General guidance is a fallback, never a third 'no-functional-match'
        # simply because the operator enabled it. This is still a proposal;
        # authorize() remains the only permission boundary.
        if not available:
            available = [r for r in plans if r['eligible']][:1]
        others = [r for r in plans if not r['eligible']]
        return (available + others)[:40]

    def eligible_candidates(self, event: dict, level: str, context=None, limit=24):
        """LLM sees ONLY enabled and level-allowed skill names/metadata."""
        plans = self.recommend(event, level, context)
        result = []
        for rec in plans:
            if not rec['eligible']:
                continue
            row = self.get(rec['name'])
            if row:
                result.append({'name': row['name'], 'description': row['description'][:220],
                               'score': rec['score'], 'reason': rec['reason']})
            if len(result) >= limit:
                break
        return result

    def authorize(self, level: str, recommendations: list[dict]) -> tuple[list[dict], list[dict]]:
        """Enforce active/allowed-level policy before loading untrusted SKILL.md."""
        if level not in VALID_LEVELS:
            raise ValueError('Invalid agent level')
        selected = []
        denied = []
        seen = set()
        for rec in recommendations[:40]:
            name = rec.get('name')
            if not isinstance(name, str) or name in seen:
                continue
            seen.add(name)
            row = self.get(name)
            if not row or not row['enabled'] or level not in row['allowed_levels']:
                denied.append(name)
                continue
            if len(selected) >= self.limit:
                # Not denied; omitted because the role has a safety cap.
                continue
            authorized = self.get(name, include_body=True)
            authorized['score'] = rec.get('score', 0)
            authorized['reason'] = rec.get('reason', 'ROOT candidate approved')
            selected.append(authorized)
        return selected, denied[:20]

    def plan(self, event: dict, levels) -> tuple[dict, dict]:
        """Rule-based plan for Sequential and compatibility modes only."""
        category = self.classify_event(event)
        return category, {level: self.recommend(event, level) for level in levels}

    def select(self, event: dict, level: str):
        """Legacy entrypoint, now using the same ROOT proposal + policy gate."""
        selected, _ = self.authorize(level, self.recommend(event, level))
        return selected
