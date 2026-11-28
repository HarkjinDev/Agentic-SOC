"""Evidence-first run comparison. No auto-scored 'accuracy' claims.

Model roles are different tasks. Latencies must not be interpreted as a model
leaderboard unless the same role, input, policy, and evaluation protocol match.
"""
import json
import statistics
from collections import defaultdict

from .db import DB
from .evaluation_v7 import role_usage, score_run


def _percentile_nearest_rank(values, percentage):
    if not values:
        return None
    vals = sorted(values)
    import math
    return vals[max(0, math.ceil(len(vals) * percentage / 100) - 1)]


def _rounded_mean(numbers):
    return round(statistics.mean(numbers), 2) if numbers else None


def run_evaluation(db: DB, run_id: str):
    run = db.one('SELECT id,case_id,engine,run_mode,model,status,started_at,finished_at FROM case_runs WHERE id=?', (run_id,))
    if not run:
        return None
    agents = db.all('SELECT run_id,level,model,status,output,elapsed_ms,started_at,finished_at FROM agent_runs WHERE run_id=? ORDER BY started_at,level', (run_id,))
    reviews = {r['level']: r for r in db.all('SELECT level,grounding,usefulness,calibration,notes,reviewed_at FROM agent_evaluations WHERE run_id=?', (run_id,))}
    findings = db.all('SELECT agent,status FROM findings WHERE run_id=?', (run_id,))
    model_calls = db.all('SELECT agent,phase,status,elapsed_ms FROM model_calls WHERE run_id=? ORDER BY id', (run_id,))
    usage_by_level = role_usage(db, run_id)
    contributions = db.all('SELECT agent,finding_id FROM finding_revisions WHERE run_id=?', (run_id,))
    skill_rows = db.all('SELECT agent,skill_name FROM skill_usage WHERE run_id=? ORDER BY id', (run_id,))
    tool_rows = db.all('SELECT agent,tool_name,status FROM tool_runs WHERE run_id=? ORDER BY id', (run_id,))
    def activity(agent, rows, field):
        return [({ 'name': item[field], **({'status': item['status']} if 'status' in item else {}) })
                for item in rows if item['agent'] == agent]

    by_level = []
    for a in agents:
        output = None
        if a['output']:
            try:
                output = json.loads(a['output'])
            except (ValueError, TypeError):
                pass
        observations = output.get('observations', []) if isinstance(output, dict) else []
        cited = {str(o.get('evidence_id')) for o in observations if isinstance(o, dict) and o.get('evidence_id')}
        level_findings = [f for f in findings if f['agent'] == a['level']]
        calls = [c for c in model_calls if c['agent'] == a['level']]
        by_level.append({
            'level': a['level'], 'model': a['model'], 'status': a['status'],
            'skills': activity(a['level'], skill_rows, 'skill_name'),
            'tools': activity(a['level'], tool_rows, 'tool_name'),
            'elapsed_ms': a['elapsed_ms'], 'observation_count': len(observations),
            'cited_evidence_count': len(cited),
            'hypothesis_count': len(output.get('hypotheses', [])) if isinstance(output, dict) else 0,
            'missing_evidence_count': len(output.get('missing_evidence', [])) if isinstance(output, dict) else 0,
            'finding_count': len(level_findings),
            'finding_contributions': sum(r['agent']==a['level'] for r in contributions),
            'unique_findings_contributed': len({r['finding_id'] for r in contributions if r['agent']==a['level']}),
            'findings_reviewed': sum(f['status']=='reviewed' for f in level_findings),
            'findings_rejected': sum(f['status']=='rejected' for f in level_findings),
            'model_inference_calls': len(calls),
            'model_call_elapsed_ms': sum(c['elapsed_ms'] for c in calls),
            'review': reviews.get(a['level']),
            'usage': usage_by_level.get(a['level'], {'sessions_with_usage':0, 'input_tokens':None, 'output_tokens':None, 'reasoning_tokens':None, 'reported_cost_usd':None, 'cost_source':'not_reported'}),
        })
    total = db.one('SELECT elapsed_ms FROM run_metrics WHERE run_id=?', (run_id,))
    return {'run_id':run_id, 'case_id':run['case_id'], 'engine':run['engine'], 'run_mode':run['run_mode'],
            'status':run['status'], 'started_at':run['started_at'], 'finished_at':run['finished_at'],
            'total_elapsed_ms':total['elapsed_ms'] if total else None, 'roles':by_level,
            'preflight_tools': activity('ROOT', tool_rows, 'tool_name'),  # historic runs
            'ingest_tools': activity('INGEST', tool_rows, 'tool_name'),
            'candidate_agreement':score_run(db, run_id),
            'evaluation_note':'Counts and durations are not detection accuracy. Human scores are subjective (1–5). '
                              'Only compare equivalent roles on the same input with matched settings.'}


def case_comparison(db: DB, case_id: str, max_runs: int=30):
    case = db.one('SELECT id,title,source FROM cases WHERE id=?', (case_id,))
    if not case:
        return None
    runs = db.all('SELECT id FROM case_runs WHERE case_id=? ORDER BY started_at DESC LIMIT ?', (case_id, max_runs))
    return {'case':case, 'runs':[run_evaluation(db, r['id']) for r in runs],
            'note':'Same case payload. Model roles, selected skills, prior agent outputs, tools and settings may vary by run. '
                   'No additional API inference is performed by this endpoint.'}


def summary(db: DB, limit: int = 250):
    # Aggregate real Docker Agent sessions only; deterministic demo is excluded.
    rows = db.all('''SELECT a.run_id,a.level,a.model,a.status,a.elapsed_ms,
                      e.grounding,e.usefulness,e.calibration
                     FROM agent_runs a
                     INNER JOIN case_runs r ON r.id=a.run_id
                     LEFT JOIN agent_evaluations e ON e.run_id=a.run_id AND e.level=a.level
                     WHERE r.engine='docker-agent'
                     ORDER BY a.started_at DESC, a.id DESC LIMIT ?''', (limit,))
    groups = defaultdict(list)
    usage_cache = {}
    error_cache = {}
    inference_cache = {}
    for row in rows:
        if row['run_id'] not in usage_cache:
            usage_cache[row['run_id']] = role_usage(db, row['run_id'])
        row['usage'] = usage_cache[row['run_id']].get(row['level'], {})
        if row['run_id'] not in inference_cache:
            inference_cache[row['run_id']] = db.all('SELECT agent,status,elapsed_ms FROM model_calls WHERE run_id=?', (row['run_id'],))
        output = row['usage'].get('output_tokens')
        calls = [call['elapsed_ms'] for call in inference_cache[row['run_id']]
                 if call['agent'] == row['level'] and call['status'] == 'completed' and call['elapsed_ms'] is not None and call['elapsed_ms'] > 0]
        # Throughput is output tokens per elapsed model-call second, including network/processing overhead.
        # Do not infer speed from wall time if no completed model call was measured.
        row['output_tokens_per_second'] = round(output * 1000 / sum(calls), 2) if output is not None and calls else None
        if row['run_id'] not in error_cache:
            error_cache[row['run_id']] = [(r['agent'], json.loads(r['details']).get('error_type'))
                for r in db.all("SELECT agent,details FROM timeline WHERE run_id=? AND type='model_call_finished'", (row['run_id'],))]
        row['errors'] = [kind for level,kind in error_cache[row['run_id']] if level==row['level'] and kind]
        groups[(row['level'],row['model'])].append(row)
    results=[]
    for (level,model),items in sorted(groups.items()):
        times=[i['elapsed_ms'] for i in items if i['status']=='completed' and i['elapsed_ms'] is not None]
        scored=[i for i in items if i['grounding'] is not None]
        results.append({
            'level':level,'model':model,'runs':len(items),
            'completed':sum(i['status']=='completed' for i in items),
            'failed':sum(i['status']=='failed' for i in items),
            'median_ms':int(statistics.median(times)) if times else None,
            'p95_ms':_percentile_nearest_rank(times,95),
            'human_review_count':len(scored),
            'grounding_mean':_rounded_mean([i['grounding'] for i in scored]),
            'usefulness_mean':_rounded_mean([i['usefulness'] for i in scored]),
            'calibration_mean':_rounded_mean([i['calibration'] for i in scored]),
            'completion_rate':round(sum(i['status']=='completed' for i in items)/len(items),4),
            'avg_input_tokens':_rounded_mean([i['usage']['input_tokens'] for i in items if i['usage'].get('input_tokens') is not None]),
            'avg_output_tokens':_rounded_mean([i['usage']['output_tokens'] for i in items if i['usage'].get('output_tokens') is not None]),
            'avg_output_tokens_per_second':_rounded_mean([i['output_tokens_per_second'] for i in items if i['status']=='completed' and i['output_tokens_per_second'] is not None]),
            'mean_reported_cost_usd':round(statistics.mean([i['usage']['reported_cost_usd'] for i in items if i['usage'].get('reported_cost_usd') is not None]), 8) if any(i['usage'].get('reported_cost_usd') is not None for i in items) else None,
            'cost_observations':sum(i['usage'].get('reported_cost_usd') is not None for i in items),
            'failure_reasons': dict(sorted(__import__('collections').Counter(
                kind for item in items for kind in item['errors']).items())),
        })
    return {'groups':results,'rows_considered':len(rows),'scope':'docker-agent only',
            'note':'Docker Agent usage and reported costs may be partial or absent; these are estimates, not billing invoices. Measured durations are wall time. Different roles and inputs are NOT directly comparable. '
                   'Scores appear only after analyst review, never from heuristic inference. '
                   'Time sampling is the latest N agent runs; no live calls.'}
