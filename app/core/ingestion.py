"""Deterministic case normalization, independent of ROOT and LLM roles.

INGEST is a backend processing stage, NOT a Docker Agent. No IOC/network
lookup, analytic pattern matching, autonomous action, or model call occurs here.
"""
import time
from .db import utcnow, to_json
from .analysis_ledger import (persist_preflight_facts, persist_case_event_facts,
                              persist_multisource_facts)
from ..tools.log_tools import log_parse


def normalize_case_input(db, run_id, case_id, event):
    """Normalize bounded, supplied case data and return parser output for reuse."""
    db.emit(run_id, case_id, 'normalization_started',
            {'stage': 'INGEST', 'purpose': 'schema_and_evidence_only'}, 'INGEST')
    persist_case_event_facts(db, run_id, case_id, event, agent='INGEST')
    persist_multisource_facts(db, run_id, case_id, event, agent='INGEST')
    tools = {}
    raw = event.get('raw_log')
    if isinstance(raw, str) and raw.strip():
        started = time.monotonic()
        db.emit(run_id, case_id, 'tool_started',
                {'tool': 'log_parse', 'stage': 'normalization', 'note': 'No threat assessment'}, 'INGEST')
        try:
            parsed = log_parse(raw)
            tools['log_parse'] = parsed
            db.execute('INSERT INTO tool_runs(run_id,agent,tool_name,status,result,error,created_at) '
                       'VALUES(?,?,?,?,?,?,?)',
                       (run_id, 'INGEST', 'log_parse', 'completed',
                        to_json({'status': 'completed', 'parsed_count': parsed['parsed_count'],
                                 'unparsed_count': len(parsed.get('unparsed', []))}), None, utcnow()))
            persist_preflight_facts(db, run_id, case_id, tools, agent='INGEST')
            db.emit(run_id, case_id, 'tool_completed',
                    {'tool': 'log_parse', 'stage': 'normalization',
                     'result': {'parsed_count': parsed['parsed_count'],
                                'unparsed_count': len(parsed.get('unparsed', []))}}, 'INGEST')
        except Exception as exc:
            # A bad format should not silently turn into a successful parse.
            db.execute('INSERT INTO tool_runs(run_id,agent,tool_name,status,result,error,created_at) '
                       'VALUES(?,?,?,?,?,?,?)',
                       (run_id, 'INGEST', 'log_parse', 'failed', None, type(exc).__name__, utcnow()))
            db.emit(run_id, case_id, 'tool_failed',
                    {'tool': 'log_parse', 'error_type': type(exc).__name__}, 'INGEST')
            tools['log_parse'] = {'tool': 'log_parse', 'status': 'failed',
                                  'error_type': type(exc).__name__}
        finally:
            elapsed = int((time.monotonic()-started)*1000)
            db.execute('INSERT INTO tool_timings(run_id,agent,tool_name,elapsed_ms,created_at) '
                       'VALUES(?,?,?,?,?)', (run_id,'INGEST','log_parse',elapsed,utcnow()))
    db.emit(run_id, case_id, 'normalization_completed',
            {'stage': 'INGEST', 'parsed_count': tools.get('log_parse', {}).get('parsed_count', 0),
             'evidence_prepared': True}, 'INGEST')
    return tools
