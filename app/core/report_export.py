"""Read-only Markdown snapshot of a persisted SOC run (v0.7.10).

Never invokes a model, changes evidence or writes a server-side report file.
All sections come directly from the selected run's SQLite records.
"""
from __future__ import annotations

from datetime import datetime, timezone
import html
import json
import re
from zoneinfo import ZoneInfo

from .db import DB
from .evaluation_v7 import role_usage

_KST = ZoneInfo('Asia/Seoul')
_MAX_TIMELINE = 10000


def skill_display_name(name: str, source: str | None) -> str:
    """Human-facing label only: preserve the policy-bound skill identifier."""
    value = str(name or '')
    if source == 'local':
        return '(local) ' + re.sub(r'-v\d{3,}$', '', value)
    return value


def _text(value: object) -> str:
    """Escape HTML and Markdown punctuation in untrusted inline fields."""
    raw = re.sub(r'[\r\n\t]+', ' ', str(value if value is not None else '—'))
    raw = html.escape(raw, quote=False)
    return re.sub(r'([\\`*_{}\[\]()#+!|])', r'\\\1', raw)


def _date(value: object) -> str:
    if not value:
        return '—'
    try:
        s = str(value)
        parsed = datetime.fromisoformat(s.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(_KST).strftime('%Y-%m-%d %H:%M:%S KST')
    except (TypeError, ValueError):
        return _text(value)


def _seconds(value: object) -> str:
    try:
        return f'{int(value) / 1000:.2f} sec' if value is not None else '—'
    except (TypeError, ValueError):
        return '—'


def _json(value: object) -> object:
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return {'unparsed': value}


def _block(value: object) -> list[str]:
    """Indented code block is robust even for evidence containing backticks."""
    body = json.dumps(_json(value), ensure_ascii=False, indent=2, default=str)
    return [''] + [('    ' + line) if line else '    ' for line in body.splitlines()] + ['']


def render_run_markdown(db: DB, run_id: str) -> str | None:
    run = db.one('SELECT * FROM case_runs WHERE id=?', (run_id,))
    if run is None:
        return None
    case = db.one('SELECT id,title,source FROM cases WHERE id=?', (run['case_id'],))
    if case is None:
        return None

    full_timeline_count = db.one('SELECT COUNT(*) AS n FROM timeline WHERE run_id=?', (run_id,))['n']
    timeline = db.all('SELECT id,agent,type,details,created_at FROM timeline WHERE run_id=? ORDER BY id LIMIT ?',
                      (run_id, _MAX_TIMELINE))
    findings = db.all('SELECT * FROM findings WHERE run_id=? ORDER BY created_at,id', (run_id,))
    facts = db.all('SELECT * FROM facts WHERE run_id=? ORDER BY created_at,id', (run_id,))
    skills = db.all('''SELECT u.agent,u.skill_name,u.reason,u.created_at,c.source
                       FROM skill_usage u LEFT JOIN skill_catalog c ON c.name=u.skill_name
                       WHERE u.run_id=? ORDER BY u.id''', (run_id,))
    # Historic local skill IDs might no longer be present in a later catalog.
    # Keep the ID and identify the local prefix from its archived usage where possible.
    local_catalog = {r['name'] for r in db.all("SELECT name FROM skill_catalog WHERE source='local'")}
    tools = db.all('SELECT id,agent,tool_name,status,result,error,created_at FROM tool_runs WHERE run_id=? ORDER BY id',
                   (run_id,))
    timings = db.all('SELECT agent,tool_name,elapsed_ms FROM tool_timings WHERE run_id=? ORDER BY id', (run_id,))
    agents = db.all('SELECT level,model,status,elapsed_ms,started_at,finished_at FROM agent_runs WHERE run_id=? '
                    'ORDER BY started_at,level', (run_id,))
    model_calls = db.all('SELECT agent,phase,model,status,elapsed_ms FROM model_calls WHERE run_id=? ORDER BY id',
                         (run_id,))
    runtime = db.one('SELECT elapsed_ms FROM run_metrics WHERE run_id=?', (run_id,))
    token_usage = role_usage(db, run_id)
    revisions = db.all('SELECT finding_id,agent,title,severity,confidence,evidence_refs,attack_techniques,'
                       'rationale,created_at FROM finding_revisions WHERE run_id=? ORDER BY id', (run_id,))
    by_finding = {}
    for r in revisions:
        by_finding.setdefault(r['finding_id'], []).append(r)

    start_events = [row for row in timeline if row['type'] == 'case_started']
    running_version = None
    if start_events:
        initial = _json(start_events[0]['details'])
        if isinstance(initial, dict):
            running_version = initial.get('software_version')

    lines = [
        '# Agentic SOC Case Analysis Report', '',
        f'- Report generator version: `v1.0.2` (package version `1.0.2`)',
        f'- Execution software version: `{_text(running_version)}`' if running_version else
        '- Execution software version: not recorded in the historical run DB',
        f'- Case: {_text(case["title"])}',
        f'- Case ID: `{_text(case["id"])}`',
        f'- Run ID: `{_text(run["id"])}`',
        f'- Event source: {_text(case["source"])}',
        f'- Engine: `{_text(run["engine"])}`',
        f'- Run mode: `{_text(run["run_mode"])}`',
        f'- Run status: `{_text(run["status"])}`',
        f'- Model: `{_text(run["model"])}`',
        f'- Started: {_date(run["started_at"])}',
        f'- Finished: {_date(run["finished_at"])}',
        f'- Report generated: {_date(datetime.now(timezone.utc).isoformat())}', '',
        '> **Caution:** Findings and ATT&CK mappings are investigation hypotheses, not proof of intrusion. '
        'This report exports persisted run records; it does not trigger analysis or external requests.', '',
        f'## 1. Execution Timeline ({full_timeline_count} entries)', '',
    ]
    if full_timeline_count > len(timeline):
        lines += [f'> Note: Timeline exceeds {_MAX_TIMELINE} entries; only the first {_MAX_TIMELINE} entries are included.', '']
    if not timeline:
        lines += ['No records', '']
    for ix, row in enumerate(timeline, 1):
        lines += [f'### {ix}. {_date(row["created_at"])} · {_text(row["agent"] or "ROOT")} · '
                  f'`{_text(row["type"])}`']
        detail = _json(row['details'])
        # Only human-facing local skill labels change; saved raw fields stay intact.
        if isinstance(detail, dict) and row['type'] in ('skill_selected', 'skill_loaded') and detail.get('skill'):
            detail = dict(detail)
            source = detail.get('source') or ('local' if detail['skill'] in local_catalog else None)
            detail['display_name'] = skill_display_name(detail['skill'], source)
        lines += _block(detail)

    lines += [f'## 2. Findings ({len(findings)} entries)', '']
    if not findings:
        lines += ['No Findings recorded; this does not establish that the case is benign.', '']
    for ix, row in enumerate(findings, 1):
        rvs = by_finding.get(row['id'], [])
        lines += [f'### {ix}. {_text(row["title"])}', '',
                  f'- Finding ID: `{_text(row["id"])}`',
                  f'- Originating agent: {_text(row["agent"])}',
                  f'- Status: {_text(row["status"])}',
                  f'- Severity / confidence: {_text(row["severity"])} / {_text(row["confidence"])}',
                  f'- Evidence: {_text(", ".join(_json(row["evidence_refs"]) or []) or "none")}',
                  f'- ATT&CK (behavioral hypothesis): {_text(", ".join(_json(row["attack_techniques"]) or []) or "none")}',
                  f'- Agent contributions: {len(rvs)} entries', '',
                  '**Rationale**', '', _text(row['rationale']), '']
        if rvs:
            lines += ['**Finding Revision History**', '']
            for j, rev in enumerate(rvs, 1):
                lines += [f'{j}. {_date(rev["created_at"])} · {_text(rev["agent"])} · '
                          f'{_text(rev["title"])} · {_text(rev["severity"])} / {_text(rev["confidence"])}',
                          f'   - Evidence: {_text(", ".join(_json(rev["evidence_refs"]) or []) or "none")}',
                          f'   - ATT&CK: {_text(", ".join(_json(rev["attack_techniques"]) or []) or "none")}',
                          f'   - Rationale: {_text(rev["rationale"])}']
            lines.append('')

    # Include human-readable ATT&CK rationale from the new audited assessment;
    # do not infer a mapping from catalog membership alone.
    assessments = [row for row in timeline if row['type'] == 'attack_mapping_assessed']
    if assessments:
        lines += ['### ATT&CK Mapping Assessments', '',
                  'Only cited behavioral hypotheses are accepted; no technique implies confirmed intrusion.', '']
        for a in assessments:
            details = _json(a['details'])
            if not isinstance(details, dict):
                continue
            names = ', '.join(details.get('accepted') or []) or 'none'
            reason = details.get('unmapped_reason') or 'cited_behavioral_candidate_accepted'
            lines += [f'- **{_text(a["agent"] or "ROOT")}** · {_text(details.get("finding_title", ""))}: '
                      f'ATT&CK {_text(names)}; assessment: {_text(reason)}; '
                      f'catalog v{_text(details.get("catalog_version") or "unavailable")}.']
            for assessment in details.get('candidate_assessments', [])[:8]:
                lines += [f'  - Candidate {_text(assessment.get("id", ""))}: confidence={_text(assessment.get("mapping_confidence", "unknown"))}, '
                          f'adversarial use={_text(assessment.get("adversarial_use", "unverified"))}; '
                          f'{_text(assessment.get("limitations", ""))}']
            for candidate in details.get('auto_accepted', [])[:8]:
                lines += [f'  - {_text(candidate.get("id", ""))}: {_text(candidate.get("basis", ""))}']
            for required in details.get('evidence_required_to_map', [])[:6]:
                lines += [f'  - Evidence required: {_text(required)}']
            for rejected in details.get('rejected', [])[:8]:
                lines += [f'  - Not mapped {_text(rejected.get("id", ""))}: {_text(rejected.get("reason", ""))}']
        lines.append('')

    lines += [f'## 3. Fact Evidence Ledger ({len(facts)} entries)', '']
    if not facts:
        lines += ['No records', '']
    for ix, row in enumerate(facts, 1):
        lines += [f'### {ix}. `{_text(row["id"])}`', '',
                  f'- Agent: {_text(row["agent"])}',
                  f'- Tool: `{_text(row["tool_name"])}`',
                  f'- Status: {_text(row["status"])}',
                  f'- Recorded at: {_date(row["created_at"])}', '', '**Persisted Fact JSON**']
        lines += _block(row['fact'])

    lines += [f'## 4. Skills by Agent ({len(skills)} entries)', '']
    if not skills:
        lines += ['No usage records', '']
    for role in ('INGEST', 'ROOT', 'L1', 'L2', 'L3'):
        matches = [s for s in skills if s['agent'] == role]
        if not matches:
            continue
        lines += [f'### {role}', '']
        for s in matches:
            source = s['source'] or ('local' if s['skill_name'] in local_catalog else None)
            shown = skill_display_name(s['skill_name'], source)
            lines += [f'- **{_text(shown)}** (ID: `{_text(s["skill_name"])}`, Source: {_text(source or "unknown")})',
                      f'  - Selection reason: {_text(s["reason"])}']
        lines.append('')

    lines += [f'## 5. Tools by Agent ({len(tools)} entries)', '']
    if not tools:
        lines += ['No usage records', '']
    # Find matching timings in call order rather than associating all repeated tool
    # executions with the last run's timing.
    timing_lists = {}
    for t in timings:
        timing_lists.setdefault((t['agent'], t['tool_name']), []).append(t['elapsed_ms'])
    for ix, t in enumerate(tools, 1):
        durations = timing_lists.get((t['agent'], t['tool_name']), [])
        elapsed = durations.pop(0) if durations else None
        lines += [f'### {ix}. `{_text(t["tool_name"])}`', '',
                  f'- Agent: {_text(t["agent"])}',
                  f'- Status: {_text(t["status"])}',
                  f'- Duration: {_seconds(elapsed)}',
                  f'- Recorded at: {_date(t["created_at"])}']
        if t['error']:
            lines.append(f'- Error: {_text(t["error"])}')
        if t['result']:
            lines += ['**Persisted Tool Result**'] + _block(t['result'])
        else:
            lines.append('')

    lines += ['## 6. Execution Performance', '',
              f'- Total runtime: **{_seconds(runtime["elapsed_ms"] if runtime else None)}**',
              f'- Agent runs: {len(agents)} entries',
              f'- Model calls: {len(model_calls)} entries',
              f'- Tool runs: {len(tools)} entries',
              f'- Fact: {len(facts)} entries',
              f'- Unique Finding: {len(findings)} entries',
              f'- Finding contributions: {len(revisions)} entries', '',
              '### Agent Durations', '']
    if not agents:
        lines += ['No records', '']
    for a in agents:
        lines.append(f'- {_text(a["level"])}: {_seconds(a["elapsed_ms"])} · {_text(a["status"])} · '
                     f'`{_text(a["model"])}`')
    lines += ['', '### Model Call Details', '']
    if not model_calls:
        lines += ['No records', '']
    # Pair each wall-clock model call with its timeline record in call order.
    model_finish = [row for row in timeline if row['type'] == 'model_call_finished']
    for index, c in enumerate(model_calls):
        lines += [f'- {_text(c["agent"])} / {_text(c["phase"])}: {_seconds(c["elapsed_ms"])} · '
                  f'{_text(c["status"])} · `{_text(c["model"])}`']
        details = _json(model_finish[index]['details']) if index < len(model_finish) else {}
        marks = details.get('latency_checkpoints_ms') if isinstance(details, dict) else None
        if marks:
            lines += [f'  - Docker Agent checkpoints (session ready / headers / first content): '
                      f'{_seconds(marks.get("session_ready"))} / {_seconds(marks.get("response_headers"))} / '
                      f'{_seconds(marks.get("first_model_content"))}']
    lines += ['', '> Checkpoints are from the local Docker Agent HTTP/SSE connection; '
                  'first model content is not proof of provider-side first-token latency.',
                  '', '### Tool Durations', '']
    if not timings:
        lines += ['No records', '']
    for t in timings:
        lines.append(f'- {_text(t["agent"])} · `{_text(t["tool_name"])}`: {_seconds(t["elapsed_ms"])}')
    lines += ['', '### Recorded Model Tokens and Estimated Cost', '']
    if not token_usage:
        lines += ['No recorded model token or cost metrics (demo or uncollected)', '']
    for role in ('ROOT', 'L1', 'L2', 'L3'):
        usage = token_usage.get(role)
        if not usage:
            continue
        cost = usage.get('reported_cost_usd')
        cost_label = f'${cost:.8f} (estimated)' if cost is not None else 'unrecorded'
        lines += [f'- {_text(role)}: Input {usage.get("input_tokens") if usage.get("input_tokens") is not None else "unrecorded"} tokens · '
                  f'Output {usage.get("output_tokens") if usage.get("output_tokens") is not None else "unrecorded"} tokens · Reported cost {cost_label}']
    lines += ['', '> Timings are observed values; relative performance requires repeated controlled trials. '
                  'Reported cost is an estimate from Docker Agent, not an actual billing record.', '']
    if run['error']:
        lines += ['## Run Error', '', _text(run['error']), '']
    return '\n'.join(lines).rstrip() + '\n'
