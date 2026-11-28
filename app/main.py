import asyncio
import json
import re
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request, Header, Query
from fastapi.responses import FileResponse, StreamingResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from .core.config import Config, load_config
from .core.db import DB, utcnow
from .core.report_export import render_run_markdown
from .core.skills import SkillRegistry
from .core.taxonomy import ENISA_CLASSES, FIRST_CAPABILITIES, TAXONOMY_VERSION, CAPABILITY_VERSION
from .core.agent_client import DockerAgentClient
from .core.model_status import ModelStatus
from .core.ollama_gateway import forward_ollama
from .core.provider_credentials import CredentialVault, PROVIDERS
from .core.provider_gateway import forward_provider
from .core.model_presets import tested_preset, USER_VERIFIED_ROLES
from .core.evaluation import summary as evaluation_summary, case_comparison, run_evaluation
from .core.evaluation_v7 import benchmark_case, get_labels, score_run
from .core.orchestrator import Orchestrator, runtime_model, build_prompt, verify_model_observations
from .models import CaseCreate, RunCreate, ModelSettings, ModelProbe, SkillPolicyChange, FindingReview, AgentEvaluationReview, CandidateLabels, ProviderKeyInput
from .tools.ioc_lookup import normalize_ioc, MAX_IOCS
from .tools.log_tools import registered_tools
from .tools.attack_lookup import catalog_status, list_techniques


def create_app(config: Config | None = None):
    config = config or load_config()
    config.data_dir.mkdir(parents=True, exist_ok=True)
    db = DB(config.data_dir / 'soc.db')
    interrupted = db.recover_interrupted()
    skills = SkillRegistry(db, config.root)
    skill_count = skills.index()
    client = DockerAgentClient(config.agent_url, config.agent_name, config.agent_token)
    vault = CredentialVault(config.data_dir)
    client.credential_vault = vault
    saved_model = db.one("SELECT value FROM settings WHERE key='llm'")
    effective_model = config.model
    agent_models = tested_preset()['agent_models'] if not saved_model and effective_model == 'gemini/gemini-3.1-flash-lite' else {}
    if saved_model:
        try:
            existing = json.loads(saved_model['value'])
            if existing.get('provider') in ('ollama', 'openai', 'anthropic', 'gemini', 'openrouter') and existing.get('model'):
                effective_model = f"{existing['provider']}/{existing['model']}"
                # Only persisted overrides that pass current validation are accepted.
                agent_models = ModelSettings.model_validate(existing).agent_models
        except (ValueError, KeyError, TypeError):
            pass
    orchestrator = Orchestrator(db, skills, client, effective_model, agent_models)
    app = FastAPI(title='Agentic SOC', version='1.0.2', docs_url='/api/docs')
    app.state.db, app.state.skills, app.state.orchestrator = db, skills, orchestrator
    model_status = ModelStatus(db, client)
    app.state.model_status = model_status
    app.state.credential_vault = vault
    orchestrator.harness.attack_data_dir = config.attack_data_dir or config.data_dir

    @app.middleware('http')
    async def security_headers(request: Request, call_next):
        if request.method in ('POST', 'PUT', 'PATCH'):
            if int(request.headers.get('content-length', '0') or '0') > 300_000:
                from fastapi.responses import JSONResponse
                return JSONResponse({'detail': 'Request body exceeds 300 KB'}, status_code=413)
        resp = await call_next(request)
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['X-Frame-Options'] = 'DENY'
        resp.headers['Referrer-Policy'] = 'no-referrer'
        resp.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'"
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    def require_admin(token):
        # The token is compared server side, not emitted by any GET endpoint.
        import hmac
        if not config.admin_token or not token or not hmac.compare_digest(token, config.admin_token):
            raise HTTPException(403, 'Admin token required (X-Admin-Token)')

    @app.get('/api/health')
    def health():
        return {'status': 'ok', 'project': 'Agentic SOC', 'version': '1.0.2',
                'indexed_skills': db.one('SELECT COUNT(*) AS n FROM skill_catalog')['n'],
                'upstream_skills': db.one("SELECT COUNT(*) AS n FROM skill_catalog WHERE source='upstream'")['n'],
                'mode': 'demo-ready', 'default_engine': config.engine if config.engine in ('demo', 'docker-agent') else 'demo', 'agent_runtime': 'not_checked', 'recovered_interrupted_runs': interrupted}

    @app.get('/api/standards')
    def standards_catalog():
        """Read-only inspection of the versioned ENISA/FIRST mapping."""
        return {'enisa': {'version': TAXONOMY_VERSION, 'incident_classes': {
                        name: list(subtypes) for name, subtypes in ENISA_CLASSES.items()},
                        'class_count': len(ENISA_CLASSES),
                        'subtype_count': sum(len(v) for v in ENISA_CLASSES.values())},
                'first': {'version': CAPABILITY_VERSION,
                          'levels': {level: {name: {'section': sec, 'keywords': list(aliases)}
                                            for name, (sec, aliases) in catalog.items()}
                                     for level, catalog in FIRST_CAPABILITIES.items()}},
                'recommendation_weights': {'first':35,'enisa':25,'telemetry':20,
                                           'task':15,'default_preference':5},
                'note':'Level mappings, keywords and scores are AI-SOC project heuristics, not official standard assignments.'}

    @app.get('/api/portfolio/scenarios')
    def portfolio_scenarios():
        from .core.portfolio_catalog import SCENARIOS
        return SCENARIOS

    @app.get('/api/samples')
    def samples():
        return sorted(p.stem for p in (config.root / 'samples').glob('*.json') if p.stem != 'ioc-consent-example')

    @app.get('/api/samples/{name}')
    def sample(name: str):
        if not name.replace('-', '').replace('_', '').isalnum() or len(name) > 80:
            raise HTTPException(400, 'Invalid sample name')
        path = config.root / 'samples' / (name + '.json')
        if not path.is_file():
            raise HTTPException(404, 'Sample not found')
        return json.loads(path.read_text(encoding='utf-8'))

    @app.get('/api/cases')
    def list_cases(limit: int = Query(default=100, ge=1, le=100),
                   offset: int = Query(default=0, ge=0),
                   q: str = Query(default='', max_length=120)):
        if q.strip():
            pattern = '%' + q.strip().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
            return db.all("SELECT id,title,source,status,created_at,updated_at FROM cases "
                          "WHERE title LIKE ? ESCAPE '\\' OR id LIKE ? ESCAPE '\\' "
                          "ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                          (pattern, pattern, limit, offset))
        return db.all('SELECT id,title,source,status,created_at,updated_at FROM cases '
                      'ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?', (limit, offset))

    @app.post('/api/cases', status_code=201)
    def create_case(body: CaseCreate):
        if len(json.dumps(body.payload, ensure_ascii=False)) > 250_000:
            raise HTTPException(413, 'Case payload exceeds 250 KB')
        case_id = db.create_case(body.payload)
        return db.get_case(case_id)

    @app.get('/api/cases/{case_id}')
    def get_case(case_id: str):
        case = db.get_case(case_id)
        if not case:
            raise HTTPException(404, 'Case not found')
        case['runs'] = db.all('SELECT * FROM case_runs WHERE case_id=? ORDER BY started_at DESC LIMIT 30', (case_id,))
        return case

    @app.delete('/api/cases/{case_id}')
    def delete_case(case_id: str, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        # Check both the persisted DB and current in-process task registry.
        if any(r.get('case_id') == case_id for r in orchestrator.active_runs()):
            raise HTTPException(409, 'Active run must be stopped before deleting this case')
        try:
            deleted = db.delete_case(case_id)
        except LookupError:
            raise HTTPException(404, 'Case not found')
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        db.audit('case_deleted', {'case_id': case_id, 'deleted_runs': deleted['deleted_runs']})
        return deleted

    @app.post('/api/cases/{case_id}/run', status_code=202)
    async def start_run(case_id: str, body: RunCreate, x_admin_token: str | None = Header(default=None)):
        if not db.get_case(case_id):
            raise HTTPException(404, 'Case not found')
        if body.engine == 'docker-agent' and not (body.model or orchestrator.default_model):
            raise HTTPException(422, 'Set a model first')
        if body.allow_model_fallback or body.adaptive_policy == 'risk_aware':
            require_admin(x_admin_token)
        if body.allow_model_fallback and (body.engine != 'docker-agent' or not body.fallback_model):
            raise HTTPException(422, 'Fallback requires Docker Agent and an explicit fallback model')
        if body.adaptive_policy != 'conservative' and body.run_mode != 'adaptive':
            raise HTTPException(422, 'Risk-aware policy only applies to Adaptive mode')
        if body.enable_ioc_lookup:
            require_admin(x_admin_token)
            values = db.get_case(case_id)['payload'].get('iocs', [])
            if not isinstance(values, list) or not 1 <= len(values) <= MAX_IOCS:
                raise HTTPException(422, 'Explicit iocs list (1–5 values) is required')
            try:
                for value in values:
                    normalize_ioc(value)
            except ValueError as ex:
                raise HTTPException(422, str(ex)) from ex
        try:
            run_id = orchestrator.begin(case_id, body.engine, body.run_mode, body.level, body.model,
                                        body.enable_ioc_lookup, body.tool_mode, body.escalate_l3,
                                        body.adaptive_policy, body.allow_model_fallback,
                                        body.fallback_model, body.max_model_calls)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {'run_id': run_id, 'status': 'queued', 'engine': body.engine, 'tool_mode': body.tool_mode}

    @app.get('/api/runs/active')
    def get_active_runs():
        return {'runs': orchestrator.active_runs(), 'note':
                'Live backend task status; remote provider cancellation cannot be guaranteed.'}

    @app.post('/api/runs/{run_id}/cancel')
    async def cancel_run(run_id: str, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        try:
            return orchestrator.cancel_run(run_id)
        except LookupError:
            raise HTTPException(404, 'Run not found')
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get('/api/runs/{run_id}')
    def get_run(run_id: str):
        row = db.get_run(run_id)
        if not row:
            raise HTTPException(404, 'Run not found')
        return row

    @app.get('/api/runs/{run_id}/trace')
    def get_trace(run_id: str):
        if not db.one('SELECT 1 FROM case_runs WHERE id=?', (run_id,)):
            raise HTTPException(404, 'Run not found')
        rows = db.all('SELECT * FROM timeline WHERE run_id=? ORDER BY id LIMIT 5000', (run_id,))
        for item in rows:
            item['details'] = json.loads(item['details'])
        return rows

    @app.get('/api/cases/{case_id}/stream')
    async def stream(case_id: str, run_id: str, request: Request, since: int = Query(default=0, ge=0)):
        run = db.one('SELECT * FROM case_runs WHERE id=? AND case_id=?', (run_id, case_id))
        if not run:
            raise HTTPException(404, 'Run not found for case')

        async def gen():
            last_id = since
            heartbeat = 0
            # Do not drop live tracing after 180 seconds: L2/ROOT can be slow.
            # FastAPI disconnect signals stop the generator when the page closes.
            while not await request.is_disconnected():
                events = db.all('SELECT * FROM timeline WHERE run_id=? AND id>? ORDER BY id LIMIT 100', (run_id, last_id))
                for item in events:
                    last_id = item['id']
                    frame = {'id': last_id, 'agent': item['agent'], 'type': item['type'],
                             'details': json.loads(item['details']), 'created_at': item['created_at']}
                    yield f'id: {last_id}\nevent: message\ndata: {json.dumps(frame, ensure_ascii=False)}\n\n'
                current = db.one('SELECT status FROM case_runs WHERE id=?', (run_id,))
                if current and current['status'] in ('completed', 'failed', 'cancelled') and not events:
                    yield f'event: end\ndata: {json.dumps(current)}\n\n'
                    return
                heartbeat += 1
                if heartbeat % 50 == 0:
                    # SSE comment keeps reverse proxies alive without writing a trace event.
                    yield ': heartbeat\n\n'
                await asyncio.sleep(0.3)
        return StreamingResponse(gen(), media_type='text/event-stream', headers={'X-Accel-Buffering': 'no'})

    @app.get('/api/skill-labels')
    def list_local_skill_ids():
        """Display hints only; Skill IDs, on-disk names and policies are unchanged."""
        rows = db.all("SELECT name FROM skill_catalog WHERE source='local' ORDER BY name")
        return {'local_skill_ids': [row['name'] for row in rows]}

    @app.get('/api/skills')
    def list_skills(query: str = '', level: str = '', enabled: bool | None = None,
                    limit: int = Query(default=100, ge=1, le=100), offset: int = Query(default=0, ge=0)):
        return skills.search(query[:200], level, enabled, limit, offset)

    @app.get('/api/skills/{name}')
    def get_skill(name: str):
        row = skills.get(name, include_body=True)
        if not row:
            raise HTTPException(404, 'Skill not found')
        return row

    @app.patch('/api/skills/{name}/policy')
    def patch_skill(name: str, body: SkillPolicyChange, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        if not skills.update_policy(name, body.enabled, body.allowed_levels):
            raise HTTPException(404, 'Skill not found')
        return skills.get(name)

    @app.post('/api/skills/reindex')
    def reindex(x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        count = skills.index()
        db.audit('skills_reindexed', {'count': count})
        return {'indexed_count': count}

    @app.get('/api/tools')
    def tools():
        items = registered_tools()
        data = catalog_status(orchestrator.harness.attack_data_dir)
        for item in items:
            if item['name'] == 'attack_lookup':
                item['catalog'] = data
                item['status'] = 'implemented' if data['available'] else 'needs_local_dataset'
        return items

    @app.get('/api/attack/catalog')
    def get_attack_catalog():
        return catalog_status(orchestrator.harness.attack_data_dir)


    @app.get('/api/attack/techniques')
    def get_attack_techniques(q: str = Query(default='', max_length=120),
                              tactic: str = Query(default='', max_length=90),
                              limit: int = Query(default=60, ge=1, le=100),
                              offset: int = Query(default=0, ge=0)):
        return list_techniques(orchestrator.harness.attack_data_dir, q, tactic, limit, offset)

    # Docker Agent's internal Ollama provider routes here over the Compose network.
    # A shared secret prevents untrusted browser clients from using the upstream relay.
    @app.api_route('/api/internal/ollama/v1/{path:path}', methods=['POST', 'GET'])
    async def internal_ollama_api(path: str, request: Request):
        return await forward_ollama(request, db, config.agent_token, path)

    # API keys never transit a GET response. Browser inputs are write-only.
    @app.get('/api/settings/credentials')
    def credential_status(x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        return {'providers': vault.status(), 'note': 'Key values are never returned; saved web keys override .env keys.'}

    @app.put('/api/settings/credentials/{provider}')
    def save_credential(provider: str, body: ProviderKeyInput,
                        x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        try:
            vault.set(provider, body.api_key)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        # Invalidate model checks; do not disclose or log key or any part of it.
        db.execute("UPDATE model_checks SET status='stale' WHERE status IN ('connected','partial')")
        db.audit('provider_key_saved', {'provider': provider})
        return {'saved': True, 'provider': provider, 'configured': True, 'key_returned': False}

    @app.delete('/api/settings/credentials/{provider}')
    def delete_credential(provider: str, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        try:
            vault.delete(provider)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        db.execute("UPDATE model_checks SET status='stale' WHERE status IN ('connected','partial')")
        db.audit('provider_key_deleted', {'provider': provider})
        return {'deleted': True, 'provider': provider}

    # The Docker Agent authenticates with DOCKER_AGENT_TOKEN as an internal
    # placeholder. A fixed upstream allowlist prevents a general-purpose proxy.
    @app.api_route('/api/internal/provider/{provider}/{path:path}', methods=['POST','GET'])
    async def internal_provider(provider: str, path: str, request: Request):
        return await forward_provider(request, vault, config.agent_token, provider, path)

    @app.get('/api/settings/llm')
    def get_llm_settings():
        data = db.one("SELECT value FROM settings WHERE key='llm'")
        if data:
            return json.loads(data['value'])
        if config.model == 'gemini/gemini-3.1-flash-lite':
            return tested_preset()
        provider, _, model = config.model.partition('/')
        return {'provider': provider, 'model': model, 'agent_models': {}}

    @app.get('/api/settings/llm/presets/verified-soc')
    def get_verified_soc_preset():
        """Read-only UI preset, NEVER modifies existing operator settings."""
        return {'name': 'verified-soc-v0.5', 'configuration': tested_preset(),
                'user_verified_roles': USER_VERIFIED_ROLES,
                'note': 'L1/L2/L3 live probes confirmed by operator. ROOT not independently verified. '
                        'Use Save & verify to apply. API calls may incur charges.'}

    @app.put('/api/settings/llm')
    def set_llm_settings(body: ModelSettings, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        data = body.model_dump()
        if 'ollama_base_url' not in body.model_fields_set:
            data.pop('ollama_base_url', None)  # Preserve old persisted settings shape.
        db.execute("INSERT INTO settings(key,value) VALUES('llm',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(data),))
        orchestrator.default_model = f'{body.provider}/{body.model}'
        orchestrator.agent_models = dict(body.agent_models)
        db.audit('model_settings_changed', {'provider': body.provider, 'model': body.model,
                                            'ollama_endpoint_configured': bool(body.ollama_base_url),
                                            'agent_model_roles': sorted(body.agent_models)})
        return {'saved': True, **data, 'note': 'Applies to future runs; no API key stored'}

    @app.get('/api/settings/llm/status')
    def get_model_status(x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        return model_status.current()

    @app.post('/api/settings/llm/verify', status_code=202)
    async def verify_saved_models(verify_all: bool = False, x_admin_token: str | None = Header(default=None)):
        """Only synthetic fixture is transmitted. Each live call can incur provider charges."""
        require_admin(x_admin_token)
        try:
            return model_status.start(verify_all=verify_all)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post('/api/settings/llm/test')
    async def test_llm(x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        try:
            result = await client.check()
            return {'status': 'connected', **result}
        except Exception as ex:
            return {'status': 'unavailable', 'runtime_healthy': False,
                    'error_type': type(ex).__name__, 'note': 'This does not test LLM inference.'}

    @app.post('/api/settings/llm/test-inference')
    async def test_model_inference(body: ModelProbe, x_admin_token: str | None = Header(default=None)):
        """Explicit authenticated paid-inference probe, synthetic fixture only; no case text."""
        require_admin(x_admin_token)
        import time
        source = {'title': 'SYNTHETIC MODEL CHECK — no real case data',
                  'source': 'generated_test_fixture', 'category': 'authentication',
                  'events': [{'id': 'probe-1', 'event_id': 4625,
                              'host': 'synthetic-host', 'username': 'synthetic-user'}]}
        model_id = runtime_model(f'{body.provider}/{body.model}')
        started = time.monotonic()
        try:
            output = await client.call('L1', build_prompt(source, 'L1', [], {}, []), model_id)
            verify_model_observations(output, source, {})
            if output.get('tool_requests'):
                raise ValueError('Probe attempted a tool request')
            status, error_type = 'passed', None
        except Exception as exc:
            # Do not echo upstream response bodies: they may include credentials or sensitive details.
            status, error_type = 'failed', type(exc).__name__
        duration = round((time.monotonic() - started) * 1000)
        db.audit('model_inference_probe', {'provider': body.provider, 'model': body.model,
                                          'status': status, 'elapsed_ms': duration,
                                          'error_type': error_type})
        return {'status': status, 'provider': body.provider, 'model': body.model,
                'elapsed_ms': duration, 'error_type': error_type,
                'note': 'Actual Docker Agent L1 inference using synthetic input only; external provider usage may incur charges.'}

    @app.get('/api/settings/llm/provider-status')
    def provider_status(x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        providers = vault.status()
        return {**{f'{name}_key_configured': providers[name]['configured'] for name in PROVIDERS},
                'sources': {name: providers[name]['source'] for name in PROVIDERS},
                'note': 'Key presence only; no credential value or live inference test is returned.'}

    @app.get('/api/runs/{run_id}/facts')
    def get_run_facts(run_id: str):
        if not db.one('SELECT 1 FROM case_runs WHERE id=?', (run_id,)):
            raise HTTPException(404, 'Run not found')
        return [{**r, 'fact': json.loads(r['fact'])} for r in db.all(
            'SELECT id,run_id,case_id,agent,tool_name,status,fact,created_at FROM facts WHERE run_id=? ORDER BY created_at,id LIMIT 500',
            (run_id,))]

    @app.get('/api/runs/{run_id}/findings')
    def get_run_findings(run_id: str):
        if not db.one('SELECT 1 FROM case_runs WHERE id=?', (run_id,)):
            raise HTTPException(404, 'Run not found')
        rows = db.all('SELECT * FROM findings WHERE run_id=? ORDER BY created_at,id LIMIT 300', (run_id,))
        # Surface confidence metadata on the Finding itself while retaining
        # the canonical ATT&CK ID list and all historical review records.
        mapping_events = [json.loads(x['details']) for x in db.all(
            "SELECT details FROM timeline WHERE run_id=? AND type='attack_mapping_assessed' ORDER BY id", (run_id,))]
        for row in rows:
            row['evidence_refs'] = json.loads(row['evidence_refs'])
            row['attack_techniques'] = json.loads(row['attack_techniques'])
            metadata = {}
            for assessment in mapping_events:
                if not set(assessment.get('evidence_refs') or []) & set(row['evidence_refs']):
                    continue
                for candidate in assessment.get('candidate_assessments') or []:
                    if candidate.get('id') in row['attack_techniques']:
                        metadata[candidate['id']] = candidate
            row['attack_candidate_assessments'] = list(metadata.values())
        for row in rows:
            revisions = db.all('SELECT agent,title,severity,confidence,evidence_refs,attack_techniques,rationale,created_at '
                               'FROM finding_revisions WHERE finding_id=? ORDER BY id LIMIT 30', (row['id'],))
            for revision in revisions:
                revision['evidence_refs'] = json.loads(revision['evidence_refs'])
                revision['attack_techniques'] = json.loads(revision['attack_techniques'])
            row['revisions'] = revisions
            row['contribution_count'] = len(revisions)
        return rows

    @app.patch('/api/findings/{finding_id}/review')
    def review_finding(finding_id: str, body: FindingReview, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        row = db.one('SELECT * FROM findings WHERE id=?', (finding_id,))
        if not row:
            raise HTTPException(404, 'Finding not found')
        db.execute('UPDATE findings SET status=? WHERE id=?', (body.status, finding_id))
        db.audit('finding_reviewed', {'finding_id': finding_id, 'status': body.status})
        db.emit(row['run_id'], row['case_id'], 'finding_reviewed',
                {'finding_id': finding_id, 'review_status': body.status}, row['agent'])
        return {'id': finding_id, 'status': body.status}

    @app.get('/api/runs/{run_id}/metrics')
    def get_run_metrics(run_id: str):
        run = db.one('SELECT c.id,c.status,m.elapsed_ms,c.engine,c.run_mode FROM case_runs c LEFT JOIN run_metrics m ON m.run_id=c.id WHERE c.id=?', (run_id,))
        if not run:
            raise HTTPException(404, 'Run not found')
        agents = db.all('SELECT level,model,status,elapsed_ms FROM agent_runs WHERE run_id=? ORDER BY started_at', (run_id,))
        skills_used = db.all('SELECT agent,skill_name,reason FROM skill_usage WHERE run_id=? ORDER BY id', (run_id,))
        tools = db.all('SELECT tr.agent,tr.tool_name,tr.status,tt.elapsed_ms FROM tool_runs tr '
                       'LEFT JOIN tool_timings tt ON tt.id=(SELECT id FROM tool_timings WHERE run_id=tr.run_id '
                       'AND agent=tr.agent AND tool_name=tr.tool_name ORDER BY id DESC LIMIT 1) '
                       'WHERE tr.run_id=? ORDER BY tr.id', (run_id,))
        model_calls = db.all('SELECT agent,phase,model,status,elapsed_ms FROM model_calls WHERE run_id=? ORDER BY id', (run_id,))
        finished = db.all("SELECT details FROM timeline WHERE run_id=? AND type='model_call_finished' ORDER BY id", (run_id,))
        for index, item in enumerate(model_calls):
            detail = json.loads(finished[index]['details']) if index < len(finished) else {}
            item['latency_checkpoints_ms'] = detail.get('latency_checkpoints_ms', {})
        return {'run': run, 'agents': agents, 'skills': skills_used, 'tools': tools, 'model_calls': model_calls,
                'finding_count': db.one('SELECT COUNT(*) AS n FROM findings WHERE run_id=?', (run_id,))['n'],
                'finding_revision_count': db.one('SELECT COUNT(*) AS n FROM finding_revisions WHERE run_id=?', (run_id,))['n'],
                'fact_count': db.one('SELECT COUNT(*) AS n FROM facts WHERE run_id=?', (run_id,))['n'],
                'note': 'Wall-clock measured locally; not a model benchmark. Demo mode is deterministic.'}

    @app.get('/api/runs/{run_id}/report.md')
    def download_run_markdown(run_id: str):
        """Download all saved findings/evidence for one completed execution."""
        run = db.one('SELECT status FROM case_runs WHERE id=?', (run_id,))
        if not run:
            raise HTTPException(404, 'Run not found')
        if run['status'] not in ('completed', 'failed', 'cancelled'):
            raise HTTPException(409, 'The run must finish before its Markdown report can be saved')
        report = render_run_markdown(db, run_id)
        if report is None:
            raise HTTPException(404, 'Case not found')
        safe_id = re.sub(r'[^A-Za-z0-9_-]', '_', run_id)[:96]
        return PlainTextResponse(report, media_type='text/markdown; charset=utf-8', headers={
            'Content-Disposition': f'attachment; filename="Agentic_SOC_{safe_id}.md"',
        })

    @app.get('/api/evaluations/cases/{case_id}/labels')
    def get_candidate_labels(case_id: str):
        if not db.get_case(case_id):
            raise HTTPException(404, 'Case not found')
        return {'case_id':case_id, 'labels':get_labels(db, case_id)}

    @app.put('/api/evaluations/cases/{case_id}/labels')
    def set_candidate_labels(case_id: str, body: CandidateLabels,
                             x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        case = db.get_case(case_id)
        if not case:
            raise HTTPException(404, 'Case not found')
        payload = case['payload']
        if not str(payload.get('source', '')).startswith('synthetic-'):
            raise HTTPException(409, 'Analyst candidate labels are restricted to synthetic fixtures')
        event_refs = {str(e.get('id')) for e in payload.get('events', []) if isinstance(e, dict) and e.get('id')}
        if not event_refs:
            raise HTTPException(422, 'Labelable synthetic event IDs are required')
        expected = [v.model_dump() for v in body.expected_candidates]
        for item in expected:
            if not set(item['evidence_refs']).issubset(event_refs):
                raise HTTPException(422, 'Label evidence must match supplied synthetic event IDs')
        if len({(v['family'], tuple(sorted(v['evidence_refs']))) for v in expected}) != len(expected):
            raise HTTPException(422, 'Duplicate expected candidate label')
        # Explicit analyst curation required; never infer labels from model output.
        db.execute("INSERT INTO evaluation_labels(case_id,expected_candidates,complete,notes,reviewed_at) "
                   "VALUES(?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET "
                   "expected_candidates=excluded.expected_candidates,complete=excluded.complete, "
                   "notes=excluded.notes,reviewed_at=excluded.reviewed_at",
                   (case_id,json.dumps(expected,ensure_ascii=False),int(body.complete),body.notes,utcnow()))
        db.audit('synthetic_candidate_labels_updated', {'case_id':case_id,'complete':body.complete,
                                                        'label_count':len(expected)})
        return {'saved':True,'case_id':case_id,'labels':get_labels(db,case_id)}

    @app.get('/api/evaluations/cases/{case_id}/benchmark')
    def case_model_benchmark(case_id: str, level: str = Query(default='L2'),
                             limit: int = Query(default=100,ge=1,le=250)):
        if level not in ('L1','L2','L3'):
            raise HTTPException(422, 'Invalid role')
        result = benchmark_case(db, case_id, level, limit)
        if result is None:
            raise HTTPException(404, 'Case not found')
        return result

    @app.get('/api/evaluations/runs/{run_id}/candidate-agreement')
    def get_candidate_agreement(run_id: str):
        result = score_run(db, run_id)
        if result is None:
            raise HTTPException(404, 'Run not found')
        return result

    @app.get('/api/evaluations/summary')
    def get_evaluations_summary(limit: int = Query(default=250, ge=1, le=500)):
        return evaluation_summary(db, limit)

    @app.get('/api/evaluations/cases/{case_id}')
    def get_case_evaluations(case_id: str):
        result = case_comparison(db, case_id)
        if not result:
            raise HTTPException(404, 'Case not found')
        return result

    @app.get('/api/evaluations/runs/{run_id}')
    def get_run_evaluation(run_id: str):
        result = run_evaluation(db, run_id)
        if not result:
            raise HTTPException(404, 'Run not found')
        return result

    @app.put('/api/evaluations/runs/{run_id}/roles/{level}/review')
    def review_agent_evaluation(run_id: str, level: str, body: AgentEvaluationReview,
                                x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        if level not in ('L1', 'L2', 'L3'):
            raise HTTPException(422, 'Only L1, L2, L3 can be reviewed')
        run = db.one('SELECT engine,status FROM case_runs WHERE id=?', (run_id,))
        agent = db.one('SELECT level,status FROM agent_runs WHERE run_id=? AND level=?', (run_id, level))
        if not run or not agent:
            raise HTTPException(404, 'Run role not found')
        if run['engine'] != 'docker-agent' or run['status'] != 'completed' or agent['status'] != 'completed':
            raise HTTPException(409, 'Only completed real Docker Agent roles can be reviewed')
        db.execute('INSERT INTO agent_evaluations(run_id,level,grounding,usefulness,calibration,notes,reviewed_at) '
                   'VALUES(?,?,?,?,?,?,?) ON CONFLICT(run_id,level) DO UPDATE SET '
                   'grounding=excluded.grounding,usefulness=excluded.usefulness, '
                   'calibration=excluded.calibration,notes=excluded.notes,reviewed_at=excluded.reviewed_at',
                   (run_id,level,body.grounding,body.usefulness,body.calibration,body.notes,utcnow()))
        db.audit('agent_evaluation_reviewed', {'run_id':run_id,'level':level,
                 'grounding':body.grounding,'usefulness':body.usefulness,'calibration':body.calibration})
        return {'saved':True,'run_id':run_id,'level':level,'review':body.model_dump(),
                'note':'Manual analyst judgment, not automatic model accuracy.'}

    @app.get('/api/audit')
    def audit(x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        return db.all('SELECT * FROM audit_events ORDER BY id DESC LIMIT 100')

    web_dir = config.root / 'app' / 'web'
    app.mount('/assets', StaticFiles(directory=str(web_dir)), name='assets')

    @app.get('/')
    def index():
        return FileResponse(web_dir / 'index.html')
    return app


app = create_app()
