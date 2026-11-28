"""Persisted live connection checks. A saved model is never considered connected without an LLM roundtrip."""
import asyncio
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from uuid import uuid4
from .db import utcnow, to_json
from .orchestrator import runtime_model, build_prompt, build_agentic_root_prompt, verify_model_observations
from .taxonomy import classify_event


def fingerprint(data: dict) -> str:
    selected = {'provider': data['provider'], 'model': data['model'],
                'agent_models': data.get('agent_models', {}),
                'ollama_base_url': data.get('ollama_base_url', 'http://ollama:11434')}
    return hashlib.sha256(json.dumps(selected, ensure_ascii=True, sort_keys=True,
                                     separators=(',', ':')).encode()).hexdigest()


def safe_probe_failure(exc):
    """Expose only a fixed diagnostic category, never provider response bodies.

    A native Docker Agent SSE `error` is otherwise surfaced as the unhelpful
    AgentRuntimeError for every role, even when the underlying HTTP status is
    a recognizable authentication, quota, or routing failure.
    """
    error_type = str(getattr(exc, 'error_type', type(exc).__name__))
    detail = str(exc).lower()
    for status, label, hint in (
        (401, 'ProviderAuthentication401', 'API 키가 거부되었습니다. 키 발급·활성화 상태를 확인하세요.'),
        (403, 'ProviderAuthorization403', '제공자 권한 또는 내부 게이트웨이 인증이 거부됐습니다. Docker Agent 로그를 확인하세요.'),
        (404, 'ProviderModel404', '모델 ID 또는 게이트웨이 API 경로를 찾지 못했습니다.'),
        (429, 'ProviderRateLimit429', '제공자 사용량 또는 요청 한도를 확인하세요.'),
        (502, 'ProviderGateway502', '제공자 게이트웨이의 외부 네트워크 연결을 확인하세요.'),
        (503, 'ProviderUnavailable503', '모델 제공자 또는 게이트웨이 서비스를 확인하세요.'),
    ):
        if re.search(r'(?<!\d)' + str(status) + r'(?!\d)', detail):
            return label, hint
    if 'api key' in detail and any(word in detail for word in ('invalid', 'missing', 'unauthorized', 'rejected')):
        return 'ProviderAuthentication', '등록한 API 키의 유효성을 확인하세요.'
    if error_type in ('MODEL_INVALID_JSON', 'MODEL_INVALID_SCHEMA'):
        return error_type, '모델 호출은 도달했지만 구조화 JSON 응답 검증에 실패했습니다.'
    if error_type in ('ReadTimeout', 'TotalTimeout', 'ConnectTimeout'):
        return error_type, 'Docker Agent 또는 제공자 응답이 지연되거나 연결되지 않았습니다.'
    if 'response text' in detail or 'stream ended' in detail:
        return 'EmptyModelResponse', '모델 출력 스트림에 유효한 응답 본문이 없습니다.'
    if 'validationerror' in error_type.lower():
        return 'ModelSchemaValidation', '모델 응답이 필수 필드 검증을 통과하지 못했습니다.'
    return error_type, '상세 원인은 docker compose 로그의 docker-agent 및 soc-web에서 확인하세요.'


class ModelStatus:
    def __init__(self, db, client):
        self.db = db
        self.client = client
        self.tasks = set()
        self.db.execute("UPDATE model_checks SET status='interrupted', finished_at=? WHERE status='checking'", (utcnow(),))

    def settings(self):
        row = self.db.one("SELECT value FROM settings WHERE key='llm'")
        return json.loads(row['value']) if row else None

    def current(self):
        settings = self.settings()
        if not settings:
            return {'status': 'not_tested', 'message': 'Save a model to run live verification.', 'roles': {}}
        row = self.db.one('SELECT * FROM model_checks ORDER BY started_at DESC, rowid DESC LIMIT 1')
        if not row:
            return {'status': 'not_tested', 'model': f"{settings['provider']}/{settings['model']}", 'roles': {}}
        result = json.loads(row['details'])
        if row['status'] in ('connected', 'partial') and row['finished_at']:
            try:
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(row['finished_at'])).total_seconds()
                if age > 1800:
                    return {'status': 'stale', 'model': f"{settings['provider']}/{settings['model']}",
                            'message': 'Connection test is over 30 minutes old; recheck before relying on it.',
                            'roles': result.get('roles', {}), 'finished_at': row['finished_at']}
            except ValueError:
                pass

        if row['fingerprint'] != fingerprint(settings):
            return {'status': 'stale', 'model': f"{settings['provider']}/{settings['model']}",
                    'message': 'Model configuration changed since this verification.', 'roles': {}}
        return {'id': row['id'], 'status': row['status'], 'started_at': row['started_at'],
                'finished_at': row['finished_at'], 'model': f"{settings['provider']}/{settings['model']}",
                'runtime': result.get('runtime', 'not_checked'), 'roles': result.get('roles', {}),
                'verify_all': bool(row['verify_all']), 'note': 'Only real synthetic inference can produce connected status.'}

    def start(self, verify_all=False):
        config = self.settings()
        if not config:
            raise ValueError('Model must be saved before verification')
        current = self.current()
        if current['status'] == 'checking':
            raise ValueError('Verification already in progress')
        check_id = 'check-' + uuid4().hex[:12]
        self.db.execute('INSERT INTO model_checks(id,fingerprint,status,verify_all,started_at,details) VALUES(?,?,?,?,?,?)',
                        (check_id, fingerprint(config), 'checking', int(verify_all), utcnow(),
                         to_json({'runtime': 'checking', 'roles': {}})))
        task = asyncio.create_task(self._verify(check_id, config, verify_all))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return self.current()

    async def _probe(self, role, event, model):
        started = time.monotonic()
        try:
            if role == 'ROOT':
                # Use the same bounded JSON contract as a real Coordinator call.
                # The synthetic check has no approved Skill candidates, so [] is
                # the only authorized recommendation; no real Skill is loaded.
                await asyncio.wait_for(self.client.plan_skills(
                    build_agentic_root_prompt(event, classify_event(event), 'initial', [], []),
                    runtime_model(model), stage='initial', candidates=[]), timeout=90)
                return {'status': 'connected', 'model': model, 'probe': 'root_planning_schema',
                        'elapsed_ms': int((time.monotonic()-started)*1000)}

            result = await asyncio.wait_for(
                self.client.call(role, build_prompt(event, role, [], {}, []), runtime_model(model)),
                timeout=90)
            # The provider roundtrip and typed Agent response already succeeded.
            # A *proposed* backend Tool request is valid L1/L2 behaviour and
            # must not be reported as a model connection failure. Nothing runs.
            checked = {'status': 'connected', 'model': model,
                       'probe': 'agent_inference_schema',
                       'elapsed_ms': int((time.monotonic()-started)*1000)}
            try:
                verify_model_observations(result, event, {})
            except ValueError:
                # Grounding is a separate quality check. A model can connect
                # successfully even if its synthetic findings need correction.
                # Real SOC runs retain STRICT grounding enforcement.
                checked['grounding'] = 'warning'
                checked['warning_type'] = 'SyntheticEvidenceValidation'
            else:
                checked['grounding'] = 'verified'
            if result.get('tool_requests'):
                checked['tool_request_proposed'] = True
            return checked
        except Exception as exc:
            # Never expose upstream bodies, exception text or credentials to the browser.
            error_type, diagnostic = safe_probe_failure(exc)
            return {'status': 'failed', 'model': model,
                    'error_type': error_type, 'diagnostic': diagnostic,
                    'elapsed_ms': int((time.monotonic()-started)*1000)}

    async def _verify(self, check_id, config, verify_all):
        details = {'runtime': 'checking', 'roles': {}}
        # Persist each completed probe so the UI can show L1/L2/L3 progress.
        def publish():
            self.db.execute('UPDATE model_checks SET details=? WHERE id=?', (to_json(details), check_id))
        event = {'title': 'SYNTHETIC MODEL CONNECTION CHECK', 'source': 'generated_test_fixture',
                 'category': 'authentication', 'events': [
                     {'id': 'probe-1', 'event_id': 4625, 'host': 'synthetic-host', 'user': 'synthetic-user'}]}
        try:
            runtime = await asyncio.wait_for(self.client.check(), timeout=12)
            if not runtime.get('runtime_healthy') or not runtime.get('configured_agent_present'):
                details['runtime'] = 'unavailable'
                details['roles']['DEFAULT'] = {'status': 'not_tested', 'error_type': 'AgentNotConfigured'}
                final = 'disconnected'
            else:
                details['runtime'] = 'connected'
                default = f"{config['provider']}/{config['model']}"
                details['roles']['DEFAULT'] = await self._probe('L1', event, default)
                publish()
                for role in ('ROOT', 'L1', 'L2', 'L3'):
                    override = config.get('agent_models', {}).get(role)
                    if override:
                        if verify_all:
                            details['roles'][role] = await self._probe(role, event, override)
                        else:
                            details['roles'][role] = {'status': 'not_tested', 'model': override,
                                                       'note': 'Role override requires full verification.'}
                    else:
                        details['roles'][role] = {'status': 'inherits_default', 'model': default,
                                                  'note': 'Default model verified; role endpoint not individually tested.'}
                    publish()
                statuses = [x['status'] for x in details['roles'].values()]
                if details['roles']['DEFAULT']['status'] != 'connected':
                    final = 'disconnected'
                elif 'failed' in statuses or 'not_tested' in statuses:
                    final = 'partial'
                else:
                    final = 'connected'
        except Exception as exc:
            details['runtime'] = 'unavailable'
            details['roles']['DEFAULT'] = {'status': 'not_tested', 'error_type': type(exc).__name__}
            final = 'disconnected'
        self.db.execute('UPDATE model_checks SET status=?,finished_at=?,details=? WHERE id=?',
                        (final, utcnow(), to_json(details), check_id))
        self.db.audit('model_live_verification', {'check_id': check_id, 'status': final,
                                                  'runtime': details['runtime'], 'verify_all': verify_all})
