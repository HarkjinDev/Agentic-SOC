import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def to_json(value):
    return json.dumps(value, ensure_ascii=False, default=str)


SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, source TEXT NOT NULL,
  payload TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'created',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS case_runs (
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL, engine TEXT NOT NULL,
  run_mode TEXT NOT NULL, model TEXT NOT NULL, status TEXT NOT NULL,
  started_at TEXT NOT NULL, finished_at TEXT, error TEXT,
  FOREIGN KEY(case_id) REFERENCES cases(id)
);
CREATE TABLE IF NOT EXISTS agent_runs (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, level TEXT NOT NULL,
  status TEXT NOT NULL, output TEXT, model TEXT NOT NULL,
  started_at TEXT NOT NULL, finished_at TEXT, elapsed_ms INTEGER,
  FOREIGN KEY(run_id) REFERENCES case_runs(id)
);
CREATE TABLE IF NOT EXISTS timeline (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, case_id TEXT NOT NULL,
  agent TEXT, type TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_timeline_run ON timeline(run_id, id);
CREATE TABLE IF NOT EXISTS skill_catalog (
  name TEXT PRIMARY KEY, description TEXT NOT NULL, tags TEXT NOT NULL,
  domain TEXT, version TEXT, relative_path TEXT NOT NULL, source TEXT NOT NULL,
  source_commit TEXT, indexed_at TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS skill_fts USING fts5(name, description, tags, content='skill_catalog', content_rowid='rowid');
CREATE TRIGGER IF NOT EXISTS skill_fts_ai AFTER INSERT ON skill_catalog BEGIN
  INSERT INTO skill_fts(rowid,name,description,tags) VALUES (new.rowid,new.name,new.description,new.tags);
END;
CREATE TRIGGER IF NOT EXISTS skill_fts_ad AFTER DELETE ON skill_catalog BEGIN
  INSERT INTO skill_fts(skill_fts,rowid,name,description,tags) VALUES('delete',old.rowid,old.name,old.description,old.tags);
END;
CREATE TRIGGER IF NOT EXISTS skill_fts_au AFTER UPDATE ON skill_catalog BEGIN
  INSERT INTO skill_fts(skill_fts,rowid,name,description,tags) VALUES('delete',old.rowid,old.name,old.description,old.tags);
  INSERT INTO skill_fts(rowid,name,description,tags) VALUES(new.rowid,new.name,new.description,new.tags);
END;
CREATE TABLE IF NOT EXISTS skill_policy (
  name TEXT PRIMARY KEY, enabled INTEGER NOT NULL,
  allowed_levels TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS skill_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, agent TEXT NOT NULL,
  skill_name TEXT NOT NULL, reason TEXT NOT NULL, source_commit TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, agent TEXT NOT NULL,
  tool_name TEXT NOT NULL, status TEXT NOT NULL, result TEXT,
  error TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS facts (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, case_id TEXT NOT NULL,
  agent TEXT NOT NULL, tool_name TEXT NOT NULL, status TEXT NOT NULL,
  fact TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_facts_run ON facts(run_id,created_at);
CREATE TABLE IF NOT EXISTS run_options (
  run_id TEXT PRIMARY KEY, tool_mode TEXT NOT NULL,
  enable_ioc_lookup INTEGER NOT NULL DEFAULT 0,
  escalate_l3 INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS model_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
  agent TEXT NOT NULL, phase TEXT NOT NULL, model TEXT NOT NULL,
  status TEXT NOT NULL, elapsed_ms INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_model_calls_run ON model_calls(run_id,id);
CREATE TABLE IF NOT EXISTS tool_timings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
  agent TEXT NOT NULL, tool_name TEXT NOT NULL, elapsed_ms INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS run_metrics (
  run_id TEXT PRIMARY KEY, elapsed_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS model_checks (
  id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, status TEXT NOT NULL,
  verify_all INTEGER NOT NULL DEFAULT 0, started_at TEXT NOT NULL,
  finished_at TEXT, details TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, case_id TEXT NOT NULL,
  agent TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
  confidence TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'proposed',
  evidence_refs TEXT NOT NULL, attack_techniques TEXT NOT NULL,
  rationale TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id,created_at);
CREATE TABLE IF NOT EXISTS finding_revisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT NOT NULL, run_id TEXT NOT NULL, agent TEXT NOT NULL,
  title TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL,
  evidence_refs TEXT NOT NULL, attack_techniques TEXT NOT NULL,
  rationale TEXT NOT NULL, created_at TEXT NOT NULL,
  FOREIGN KEY(finding_id) REFERENCES findings(id)
);
CREATE INDEX IF NOT EXISTS idx_finding_revisions ON finding_revisions(finding_id,id);

CREATE TABLE IF NOT EXISTS agent_evaluations (
  run_id TEXT NOT NULL, level TEXT NOT NULL,
  grounding INTEGER NOT NULL CHECK(grounding BETWEEN 1 AND 5),
  usefulness INTEGER NOT NULL CHECK(usefulness BETWEEN 1 AND 5),
  calibration INTEGER NOT NULL CHECK(calibration BETWEEN 1 AND 5),
  notes TEXT NOT NULL DEFAULT '', reviewed_at TEXT NOT NULL,
  PRIMARY KEY(run_id,level),
  FOREIGN KEY(run_id) REFERENCES case_runs(id)
);
CREATE INDEX IF NOT EXISTS idx_agent_evaluations_run ON agent_evaluations(run_id);
-- Analyst-labelled synthetic candidates. This does NOT assert a real compromise.
-- Labels are never inferred from the LLM output or generated on GET.
CREATE TABLE IF NOT EXISTS evaluation_labels (
  case_id TEXT PRIMARY KEY,
  expected_candidates TEXT NOT NULL,
  complete INTEGER NOT NULL DEFAULT 0,
  notes TEXT NOT NULL,
  reviewed_at TEXT NOT NULL,
  FOREIGN KEY(case_id) REFERENCES cases(id)
);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL,
  detail TEXT NOT NULL, created_at TEXT NOT NULL
);
"""


class DB:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(SCHEMA)
            # Additive migration: existing v0.5.2 volumes are preserved.
            cols = {r['name'] for r in conn.execute('PRAGMA table_info(run_options)')}
            if 'escalate_l3' not in cols:
                conn.execute('ALTER TABLE run_options ADD COLUMN escalate_l3 INTEGER NOT NULL DEFAULT 0')
            for column, spec in (
                ('adaptive_policy', "TEXT NOT NULL DEFAULT 'conservative'"),
                ('allow_model_fallback', 'INTEGER NOT NULL DEFAULT 0'),
                ('fallback_model', "TEXT NOT NULL DEFAULT ''"),
                ('max_model_calls', 'INTEGER NOT NULL DEFAULT 6'),
            ):
                if column not in cols:
                    conn.execute(f'ALTER TABLE run_options ADD COLUMN {column} {spec}')
            # A restart cannot confirm an in-flight model check.
            conn.execute("UPDATE model_checks SET status='interrupted',finished_at=? WHERE status='checking'", (utcnow(),))

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=20, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA busy_timeout=20000')
        conn.execute('PRAGMA foreign_keys=ON')
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def execute(self, sql, args=()):
        with self.connect() as conn:
            return conn.execute(sql, args).rowcount

    def one(self, sql, args=()):
        with self.connect() as conn:
            row = conn.execute(sql, args).fetchone()
            return dict(row) if row else None

    def all(self, sql, args=()):
        with self.connect() as conn:
            return [dict(r) for r in conn.execute(sql, args).fetchall()]

    def emit(self, run_id: str, case_id: str, event_type: str, details=None, agent=None):
        when = utcnow()
        with self.connect() as conn:
            cur = conn.execute(
                'INSERT INTO timeline(run_id,case_id,agent,type,details,created_at) VALUES(?,?,?,?,?,?)',
                (run_id, case_id, agent, event_type, to_json(details or {}), when),
            )
            return cur.lastrowid

    def audit(self, action, detail):
        self.execute('INSERT INTO audit_events(action,detail,created_at) VALUES(?,?,?)',
                     (action, to_json(detail), utcnow()))

    def recover_interrupted(self):
        """Mark orphaned in-process runs as failed on server boot; never replay side effects."""
        pending = self.all("SELECT id,case_id FROM case_runs WHERE status IN ('queued','running','cancelling')")
        for row in pending:
            self.execute("UPDATE case_runs SET status='failed',error=?,finished_at=? WHERE id=?",
                         ('Process exited before completion; retry requires a new run', utcnow(), row['id']))
            self.execute("UPDATE agent_runs SET status='failed',finished_at=? WHERE run_id=? AND status='running'",
                         (utcnow(), row['id']))
            self.execute("UPDATE cases SET status='failed',updated_at=? WHERE id=?", (utcnow(), row['case_id']))
            self.emit(row['id'], row['case_id'], 'run_interrupted',
                      {'reason': 'Run interrupted during backend restart; no automatic replay'})
        return len(pending)

    def create_case(self, payload: dict):
        case_id = 'case-' + uuid4().hex[:12]
        when = utcnow()
        self.execute('INSERT INTO cases VALUES(?,?,?,?,?,?,?)', (
            case_id, str(payload.get('title') or payload.get('category') or 'New case')[:200],
            str(payload.get('source') or 'manual')[:100], to_json(payload), 'created', when, when
        ))
        return case_id

    def get_case(self, case_id):
        row = self.one('SELECT * FROM cases WHERE id=?', (case_id,))
        if row:
            row['payload'] = json.loads(row['payload'])
        return row

    def delete_case(self, case_id: str) -> dict:
        """Transactional full delete; reject in-flight work; never touch other cases.

        Not every old table defines foreign keys, so delete all run-linked rows
        explicitly before deleting cases. Never delete global model checks or
        Skill definitions/policies.
        """
        with self.connect() as conn:
            case = conn.execute('SELECT id FROM cases WHERE id=?', (case_id,)).fetchone()
            if not case:
                raise LookupError('Case not found')
            busy = conn.execute("SELECT id FROM case_runs WHERE case_id=? AND status IN ('queued','running','cancelling') LIMIT 1", (case_id,)).fetchone()
            if busy:
                raise ValueError('Cannot delete a case with an active run; stop it first')
            runs = [r['id'] for r in conn.execute('SELECT id FROM case_runs WHERE case_id=?', (case_id,))]
            for rid in runs:
                # Parent Findings carry a reference from revisions.
                conn.execute('DELETE FROM finding_revisions WHERE run_id=? OR finding_id IN (SELECT id FROM findings WHERE run_id=?)', (rid, rid))
                for table in ('agent_evaluations','agent_runs','run_options','model_calls',
                              'tool_timings','run_metrics','findings','skill_usage',
                              'tool_runs','facts','timeline'):
                    conn.execute(f'DELETE FROM {table} WHERE run_id=?', (rid,))
            # A future/partial run may have written a case-level timeline or fact.
            for table in ('timeline','facts','findings'):
                conn.execute(f'DELETE FROM {table} WHERE case_id=?', (case_id,))
            conn.execute('DELETE FROM evaluation_labels WHERE case_id=?', (case_id,))
            conn.execute('DELETE FROM case_runs WHERE case_id=?', (case_id,))
            conn.execute('DELETE FROM cases WHERE id=?', (case_id,))
            return {'deleted': True, 'case_id': case_id, 'deleted_runs': len(runs)}

    def get_run(self, run_id):
        row = self.one('SELECT * FROM case_runs WHERE id=?', (run_id,))
        if row:
            row['tool_options'] = self.one('SELECT tool_mode,enable_ioc_lookup,escalate_l3,adaptive_policy,allow_model_fallback,fallback_model,max_model_calls FROM run_options WHERE run_id=?', (run_id,)) or {'tool_mode':'preflight','enable_ioc_lookup':0}
            row['agents'] = self.all('SELECT * FROM agent_runs WHERE run_id=? ORDER BY started_at', (run_id,))
            for a in row['agents']:
                if a.get('output'):
                    a['output'] = json.loads(a['output'])
        return row
