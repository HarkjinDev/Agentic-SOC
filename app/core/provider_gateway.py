"""Narrow, authenticated cloud-provider relay for web-managed credentials.

No arbitrary destinations, cookies, caller-controlled Authorization or redirects.
The upstream request may contain synthetic case text, but API credentials
are never returned to web clients or written to audit records.
"""
from __future__ import annotations
import hmac
import re
from urllib.parse import urlencode
import httpx
from fastapi import HTTPException, Request
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask

UPSTREAM = {'openai': 'https://api.openai.com',
            'openrouter': 'https://openrouter.ai/api',
            'anthropic': 'https://api.anthropic.com',
            'gemini': 'https://generativelanguage.googleapis.com'}


def allowed(provider, method, path):
    if provider in ('openai', 'openrouter'):
        return (method == 'POST' and path in ('v1/chat/completions', 'v1/responses')) or (method == 'GET' and path == 'v1/models')
    if provider == 'anthropic':
        return method == 'POST' and path in ('v1/messages', 'v1/messages/count_tokens')
    if provider == 'gemini':
        return method == 'POST' and bool(re.fullmatch(r'v1(?:beta)?/models/[a-zA-Z0-9._-]{1,120}:(?:generateContent|streamGenerateContent|countTokens)', path))
    return False


async def forward_provider(request: Request, vault, agent_token: str, provider: str, path: str):
    # Native Gemini and Anthropic clients may use x-goog-api-key / x-api-key
    # instead of Authorization. Their placeholder is the internal gateway token.
    bearer = request.headers.get('authorization', '')
    bearer = bearer[7:] if bearer.lower().startswith('bearer ') else ''
    candidates = (bearer, request.headers.get('x-goog-api-key', ''), request.headers.get('x-api-key', ''), request.query_params.get('key', ''))
    if not agent_token or not any(hmac.compare_digest(value, agent_token) for value in candidates):
        raise HTTPException(403, 'Internal provider authentication required')
    if provider not in UPSTREAM or not allowed(provider, request.method, path):
        raise HTTPException(404, 'Provider API path not allowed')
    secret = vault.get_web(provider)
    if not secret:
        raise HTTPException(503, 'Provider API key is not configured in the web vault')
    body = await request.body() if request.method == 'POST' else b''
    if len(body) > 300_000:
        raise HTTPException(413, 'Provider request too large')
    # The relay does not forward Content-Encoding; request identity and decode if
    # the provider compresses regardless (HTTPX aiter_bytes, not aiter_raw).
    headers = {'content-type': request.headers.get('content-type', 'application/json'),
               'accept': request.headers.get('accept', 'application/json'),
               'accept-encoding': 'identity'}
    if provider == 'anthropic':
        headers.update({'x-api-key': secret,
                        'anthropic-version': request.headers.get('anthropic-version', '2023-06-01')})
        if request.headers.get('anthropic-beta'):
            headers['anthropic-beta'] = request.headers['anthropic-beta']
    elif provider == 'gemini':
        headers['x-goog-api-key'] = secret
    else:
        headers['authorization'] = 'Bearer ' + secret
    query = dict(request.query_params)
    # Gemini SDK can supply an API key as query parameter, but it must never
    # override the web credential; keep only a bounded supported query set.
    query = {k:v for k,v in query.items() if k in ('alt', '$alt') and len(v) <= 24}
    target = UPSTREAM[provider] + '/' + path
    if query:
        target += '?' + urlencode(query)
    client = httpx.AsyncClient(timeout=httpx.Timeout(connect=10, read=240, write=30, pool=10),
                               trust_env=False, follow_redirects=False)
    try:
        upstream = await client.send(client.build_request(request.method, target,
                       content=body if request.method == 'POST' else None, headers=headers), stream=True)
    except httpx.HTTPError:
        await client.aclose()
        raise HTTPException(502, 'Provider transport error; inspect server networking')

    async def close():
        await upstream.aclose()
        await client.aclose()

    content_type = upstream.headers.get('content-type', 'application/json')
    return StreamingResponse(upstream.aiter_bytes(), status_code=upstream.status_code,
               media_type=content_type.split(';')[0], background=BackgroundTask(close),
               headers={'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no'})
