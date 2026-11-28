"""v0.7 evidence-first model evaluation.

No model calls: all results come from persisted Docker Agent traces.
Labels represent analyst-selected expected *candidate* findings in synthetic
fixtures, never actual breach ground truth. Missing usage/cost stays unknown.
"""
from __future__ import annotations
import hashlib
import json
import math
import statistics
from collections import defaultdict
from .db import DB
from .analysis_ledger import finding_family


def _read(text, default):
    try:
        return json.loads(text) if isinstance(text, str) else (text if text is not None else default)
    except (TypeError, ValueError):
        return default


def _number(value):
    try:
        result = float(value)
        return result if math.isfinite(result) and result >= 0 else None
    except (TypeError, ValueError):
        return None


def _mean(values):
    return round(statistics.mean(values), 3) if values else None


def _median(values):
    return round(statistics.median(values), 2) if values else None


def _p95(values):
    return sorted(values)[max(0, math.ceil(len(values) * .95)-1)] if values else None


def role_usage(db: DB, run_id: str):
    """Last usage record per Docker Agent session, avoiding double counting.

    `cost` is a Docker Agent reported *estimate*, not a provider invoice.
    Don't fabricate totals if no usage was emitted (e.g. timed-out sessions).
    """
    rows = db.all("SELECT agent,type,details FROM timeline WHERE run_id=? AND type='docker_agent_token_usage' ORDER BY id", (run_id,))
    by_session = {}
    for n, row in enumerate(rows):
        details = _read(row['details'], {})
        usage = details.get('usage') or {}
        if not isinstance(usage, dict):
            continue
        key = (row['agent'], details.get('session_id') or f'unknown-{n}')
        by_session[key] = usage
    groups = defaultdict(list)
    for (role, _), usage in by_session.items():
        groups[role].append(usage)
    result = {}
    for role, usages in groups.items():
        input_tokens = [_number(u.get('input_tokens')) for u in usages]
        output_tokens = [_number(u.get('output_tokens')) for u in usages]
        reasoning_tokens = [_number(u.get('last_message', {}).get('reasoning_tokens')) for u in usages]
        costs = [_number(u.get('cost', u.get('last_message', {}).get('Cost'))) for u in usages]
        result[role] = {
            'sessions_with_usage': len(usages),
            'input_tokens': int(sum(v for v in input_tokens if v is not None)) if any(v is not None for v in input_tokens) else None,
            'output_tokens': int(sum(v for v in output_tokens if v is not None)) if any(v is not None for v in output_tokens) else None,
            'reasoning_tokens': int(sum(v for v in reasoning_tokens if v is not None)) if any(v is not None for v in reasoning_tokens) else None,
            'reported_cost_usd': round(sum(v for v in costs if v is not None), 8) if any(v is not None for v in costs) else None,
            'cost_source': 'docker_agent_reported_estimate' if any(v is not None for v in costs) else 'not_reported',
        }
    return result


def get_labels(db: DB, case_id: str):
    row = db.one('SELECT expected_candidates,complete,notes,reviewed_at FROM evaluation_labels WHERE case_id=?', (case_id,))
    if row is None:
        return None
    return {**{k: row[k] for k in ('complete', 'notes', 'reviewed_at')},
            'complete': bool(row['complete']),
            'expected_candidates': _read(row['expected_candidates'], []),
            'meaning': 'Analyst-labeled expected candidate finding, NOT verified attack or compromise'}


def _match_predictions(predicted, expected):
    """One-to-one deterministic family+evidence-subset matching.

    A duplicate prediction can never be credited as a second true positive.
    """
    matched = set()
    tp = 0
    for pred in predicted:
        family = finding_family(pred['title'])
        refs = set(_read(pred.get('evidence_refs'), []))
        for i, label in enumerate(expected):
            if i in matched or family != label['family']:
                continue
            if set(label['evidence_refs']).issubset(refs):
                matched.add(i)
                tp += 1
                break
    return tp, len(predicted)-tp, len(expected)-tp


def score_run(db: DB, run_id: str):
    """Return synthetic *candidate detection agreement*, not attack accuracy.

    Only fully-labeled synthetic cases permit FP/FN, precision/recall/F1.
    Unreviewed real cases and incomplete label sets remain unscored.
    """
    run = db.one('SELECT case_id,engine,status FROM case_runs WHERE id=?', (run_id,))
    if not run:
        return None
    case = db.get_case(run['case_id'])
    labels = get_labels(db, run['case_id'])
    base = {'run_id': run_id, 'eligible': False, 'reason': None,
            'metric_name': 'synthetic_candidate_finding_agreement', 'not_attack_accuracy': True}
    if run['engine'] != 'docker-agent' or run['status'] != 'completed':
        return {**base, 'reason': 'requires_completed_docker_agent_run'}
    if not case or not str(case['payload'].get('source', '')).startswith('synthetic-'):
        return {**base, 'reason': 'synthetic_case_only'}
    if not labels or not labels['complete']:
        return {**base, 'reason': 'analyst_complete_labels_required'}
    predictions = db.all("SELECT title,evidence_refs FROM findings WHERE run_id=?", (run_id,))
    tp, fp, fn = _match_predictions(predictions, labels['expected_candidates'])
    # Empty ground truth and no predictions is correct negative case; no denominator.
    precision = tp / (tp+fp) if tp+fp else None
    recall = tp / (tp+fn) if tp+fn else None
    f1 = (2*precision*recall/(precision+recall)) if precision is not None and recall is not None and precision+recall else (0.0 if precision is not None and recall is not None else None)
    return {**base, 'eligible': True, 'reason': 'analyst_labeled_synthetic_candidates',
            'true_positive': tp, 'false_positive': fp, 'false_negative': fn,
            'precision': round(precision, 4) if precision is not None else None,
            'recall': round(recall, 4) if recall is not None else None,
            'f1': round(f1, 4) if f1 is not None else None,
            'expected_candidates': len(labels['expected_candidates']), 'predicted_candidates': len(predictions)}


def _run_conditions(db, run_id, role):
    opts = db.one('SELECT * FROM run_options WHERE run_id=?', (run_id,)) or {}
    skills = db.all('SELECT skill_name,source_commit FROM skill_usage WHERE run_id=? AND agent=? ORDER BY skill_name', (run_id, role))
    tools = db.all('SELECT tool_name,status,result FROM tool_runs WHERE run_id=? ORDER BY tool_name,id', (run_id,))
    # Keep actual tool result bytes out of the API; only a stable hash participates.
    tool_digest = hashlib.sha256(json.dumps([
        (r['tool_name'], r['status'], _read(r['result'], None)) for r in tools
    ], sort_keys=True, ensure_ascii=False, default=str).encode('utf-8')).hexdigest()[:12]
    key = {
        'role': role, 'run_mode': 'manual', 'tool_mode': opts.get('tool_mode', 'preflight'),
        'ioc_lookup': bool(opts.get('enable_ioc_lookup', 0)),
        'fallback_allowed': bool(opts.get('allow_model_fallback', 0)),
        'skills': [(r['skill_name'], r['source_commit'] or '') for r in skills],
        'tool_digest': tool_digest,
    }
    digest = hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest()[:12]
    return digest, {'role': role, 'run_mode': 'manual', 'tool_mode': key['tool_mode'],
                    'ioc_lookup': key['ioc_lookup'], 'fallback_allowed': key['fallback_allowed'],
                    'skills': [r[0] for r in key['skills']], 'tool_digest': tool_digest}


def benchmark_case(db: DB, case_id: str, role: str, limit: int = 100):
    """Compare only identical-case manual single-role invocations.

    Sequential/adaptive runs cannot be automatically ranked: previous agents'
    outputs differ and alter the role input, even for the same case.
    """
    case = db.one('SELECT id,title FROM cases WHERE id=?', (case_id,))
    if not case:
        return None
    rows = db.all('''SELECT r.id,r.status,r.run_mode,r.engine,r.started_at,
                      a.model,a.status AS agent_status,a.elapsed_ms
                     FROM case_runs r JOIN agent_runs a ON a.run_id=r.id
                     WHERE r.case_id=? AND a.level=? ORDER BY r.started_at DESC,r.id DESC LIMIT ?''',
                  (case_id, role, limit))
    excluded = defaultdict(int)
    by_cohort = defaultdict(list)
    for row in rows:
        if row['engine'] != 'docker-agent' or row['run_mode'] != 'manual':
            excluded['not_real_manual_role'] += 1
            continue
        calls = db.all('SELECT model,phase,status FROM model_calls WHERE run_id=? AND agent=? ORDER BY id', (row['id'], role))
        if len(calls) != 1 or calls[0]['phase'] != 'initial':
            excluded['retries_or_missing_call_history'] += 1
            continue
        key, conditions = _run_conditions(db, row['id'], role)
        usage = role_usage(db, row['id']).get(role, {})
        by_cohort[key].append({'run_id': row['id'], 'model': calls[0]['model'],
                               'status': row['agent_status'], 'run_status': row['status'],
                               'elapsed_ms': row['elapsed_ms'],
                               'usage': usage, 'candidate_agreement': score_run(db, row['id']),
                               'conditions': conditions})
    cohorts = []
    for key, items in sorted(by_cohort.items()):
        by_model = defaultdict(list)
        for item in items:
            by_model[item['model']].append(item)
        models = []
        for model, runs in sorted(by_model.items()):
            completed = [r for r in runs if r['status']=='completed']
            latencies = [r['elapsed_ms'] for r in completed if r['elapsed_ms'] is not None]
            token_inputs = [r['usage']['input_tokens'] for r in runs if r['usage'].get('input_tokens') is not None]
            token_outputs = [r['usage']['output_tokens'] for r in runs if r['usage'].get('output_tokens') is not None]
            costs = [r['usage']['reported_cost_usd'] for r in runs if r['usage'].get('reported_cost_usd') is not None]
            models.append({'model': model, 'attempts': len(runs), 'completed': len(completed),
                           'failed': len(runs)-len(completed),
                           'completion_rate': round(len(completed)/len(runs), 4),
                           'median_ms': _median(latencies), 'p95_ms': _p95(latencies),
                           'avg_input_tokens': _mean(token_inputs), 'avg_output_tokens': _mean(token_outputs),
                           'mean_reported_cost_usd': round(statistics.mean(costs), 8) if costs else None,
                           'cost_observations': len(costs),
                           'run_ids': [r['run_id'] for r in runs],
                           'agreement': [r['candidate_agreement'] for r in runs if r['candidate_agreement']['eligible']]})
        cohorts.append({'fingerprint': key, 'conditions': items[0]['conditions'], 'models': models,
                        'is_ab_comparison': len(models) >= 2})
    return {'case':case, 'role':role, 'cohorts':cohorts, 'excluded':dict(excluded),
            'note':'Same case and manual role, matching tool output/skill selection/config only. '
                   'Repeated requests may have provider queue variability. Sequential and Adaptive are excluded '
                   'because prior-agent context differs; reported cost is not a provider invoice. '
                   'Candidate agreement requires fully human-labelled synthetic fixtures.'}
