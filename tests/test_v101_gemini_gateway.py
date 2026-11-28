"""v1.0.1: web-managed Gemini key transport + safe diagnostics (no paid API)."""
import asyncio
import gzip
from functools import partial

import httpx
import pytest
from fastapi import HTTPException, Request

from app.core import provider_gateway, ollama_gateway
from app.core.model_status import safe_probe_failure
from app.core.agent_client import AgentRuntimeError


class FakeVault:
    def get_web(self, provider):
        return 'synthetic-secret-not-real' if provider == 'gemini' else None


def make_request(token='synthetic-agent-token', path='v1beta/models/gemini-test:streamGenerateContent', content=b'{}'):
    messages = [{'type':'http.request','body':content,'more_body':False}]
    async def receive():
        return messages.pop(0) if messages else {'type':'http.disconnect'}
    return Request({'type':'http','method':'POST', 'scheme':'http',
                    'path':'/api/internal/provider/gemini/'+path,
                    'headers':[(b'authorization',('Bearer '+token).encode()),
                               (b'content-type',b'application/json'),
                               (b'accept',b'text/event-stream')],
                    'query_string':b'alt=sse'}, receive)


@pytest.mark.asyncio
async def test_gemini_gzip_is_decoded_without_forwarded_content_encoding(monkeypatch):
    seen = {}
    expected = b'data: {"candidates":[{"content":{"parts":[{"text":"OK"}]}}]}\n\n'
    def upstream(request):
        seen['url'] = str(request.url)
        seen['key'] = request.headers.get('x-goog-api-key')
        seen['accept_encoding'] = request.headers.get('accept-encoding')
        return httpx.Response(200, headers={'content-type':'text/event-stream', 'content-encoding':'gzip'},
                              content=gzip.compress(expected))
    transport = httpx.MockTransport(upstream)
    original = httpx.AsyncClient
    monkeypatch.setattr(provider_gateway.httpx, 'AsyncClient', partial(original, transport=transport))
    response = await provider_gateway.forward_provider(make_request(), FakeVault(), 'synthetic-agent-token',
                                                       'gemini','v1beta/models/gemini-test:streamGenerateContent')
    body = b''.join([part async for part in response.body_iterator])
    await response.background()
    assert response.status_code == 200
    assert body == expected
    assert response.headers.get('content-encoding') is None
    assert seen['accept_encoding'] == 'identity'
    assert seen['key'] == 'synthetic-secret-not-real'
    assert seen['url'].endswith('?alt=sse')
    assert b'synthetic-secret-not-real' not in body


@pytest.mark.asyncio
async def test_gateway_blocks_unauthenticated_and_nonallowlisted_requests():
    with pytest.raises(HTTPException) as exc:
        await provider_gateway.forward_provider(make_request(token='wrong'), FakeVault(),
                        'synthetic-agent-token', 'gemini','v1beta/models/test:streamGenerateContent')
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        await provider_gateway.forward_provider(make_request(), FakeVault(),
                        'synthetic-agent-token','gemini','v1beta/models/test:delete')
    assert exc.value.status_code == 404


@pytest.mark.parametrize('sample,expected',[
    ('Docker Agent error: upstream HTTP 401 Unauthorized','ProviderAuthentication401'),
    ('Docker Agent error: HTTP 403 Forbidden','ProviderAuthorization403'),
    ('Docker Agent error: status 404 Not Found','ProviderModel404'),
    ('Docker Agent error: status 429 quota exceeded','ProviderRateLimit429'),
    ('Docker Agent error: HTTP 502 Bad Gateway','ProviderGateway502'),
    ('Docker Agent returned no response text','EmptyModelResponse'),
])
def test_safe_probe_classification_no_raw_secret(sample,expected):
    key='secret-should-never-be-returned'
    category,hint=safe_probe_failure(AgentRuntimeError(sample+' '+key))
    assert category == expected
    assert key not in category+hint


def test_probes_keep_structured_json_errors():
    code,hint=safe_probe_failure(AgentRuntimeError('Invalid JSON', error_type='MODEL_INVALID_JSON'))
    assert code == 'MODEL_INVALID_JSON'
    assert 'JSON' in hint


def test_web_ui_shows_safe_diagnostic_field():
    from pathlib import Path
    appjs=(Path(__file__).resolve().parents[1]/'app/web/app.js').read_text()
    assert 'escapeHTML(r.diagnostic)' in appjs


def test_v101_release_gateway_sources_are_decoded():
    from pathlib import Path
    root=Path(__file__).resolve().parents[1]
    for name in ['provider_gateway.py','ollama_gateway.py']:
        text=(root/'app/core'/name).read_text()
        assert 'upstream.aiter_raw()' not in text
        assert 'upstream.aiter_bytes()' in text
        assert "'accept-encoding': 'identity'" in text


def test_browser_gemini_key_is_used_for_google_model_routing(client):
    key = 'synthetic-google-key-for-local-test-only'
    admin={'X-Admin-Token':'test-admin'}
    saved=client.put('/api/settings/credentials/gemini', json={'api_key':key}, headers=admin)
    assert saved.status_code == 200
    assert key not in saved.text
    status=client.get('/api/settings/credentials',headers=admin).json()['providers']['gemini']
    assert status == {'configured':True,'source':'web'}
    assert client.app.state.credential_vault.route_model('google/gemini-3.1-flash-lite') == \
           'web_gemini/gemini-3.1-flash-lite'
    assert client.app.state.credential_vault.route_model('openrouter/qwen/qwen3.8-flash') == \
           'openrouter/qwen/qwen3.8-flash'


def test_fresh_gemini_default_does_not_select_old_hydrogen():
    from app.core.model_presets import tested_preset
    preset=tested_preset()
    assert preset['provider'] == 'gemini'
    assert preset['agent_models']['L3'] == 'gemini/gemini-3.5-flash-lite'
