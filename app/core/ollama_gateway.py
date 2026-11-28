"""Administrator-configured Ollama endpoint behind the authenticated Docker Agent provider.

The provider's URL is stable in soc-agent.yaml; only the admin-approved upstream
changes in SQLite. Nothing is exposed as a general-purpose HTTP proxy.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import re
from urllib.parse import urlsplit, urlunsplit

import httpx
from fastapi import HTTPException, Request
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask

DEFAULT_OLLAMA_BASE_URL = 'http://ollama:11434'
ALLOWED_METHOD_PATH = {('POST', 'chat/completions'), ('GET', 'models')}


def normalize_ollama_base_url(value: str | None) -> str:
    """Only a plain http(s) Ollama origin; do not accept arbitrary paths or secrets."""
    raw = (value or DEFAULT_OLLAMA_BASE_URL).strip()
    try:
        url = urlsplit(raw)
        port = url.port  # may raise for malformed ports
        host = (url.hostname or '').lower()
    except ValueError as exc:
        raise ValueError('Ollama 주소의 포트 번호가 올바르지 않습니다.') from exc
    if (url.scheme not in ('http', 'https') or not host or not port or
            url.username is not None or url.password is not None or
            url.query or url.fragment or url.path.rstrip('/') not in ('', '/v1')):
        raise ValueError('Ollama 주소는 http(s)://호스트:포트 형식이어야 합니다. /v1 이외 경로·계정 정보·쿼리는 허용되지 않습니다.')
    if port < 1 or port > 65535:
        raise ValueError('Ollama 주소의 포트 범위가 올바르지 않습니다.')
    if host in ('0.0.0.0', '::', 'soc-web', 'docker-agent', 'metadata.google.internal'):
        raise ValueError('이 주소는 Ollama 서버 대상으로 사용할 수 없습니다.')
    if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,252}', host) and ':' not in host:
        raise ValueError('Ollama 호스트 이름이 올바르지 않습니다.')
    if host in ('localhost', '127.0.0.1', '::1'):
        host = 'host.docker.internal'
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise ValueError('링크 로컬·예약·멀티캐스트 주소는 허용되지 않습니다.')
    except ValueError as exc:
        if '허용되지 않습니다' in str(exc):
            raise
    # Inside Compose, localhost resolves to the application container, NOT the
    # Mac/Windows host. Docker Desktop and the Compose extra_hosts alias work.
    normalized_host = f'[{host}]' if ':' in host else host
    return urlunsplit((url.scheme, f'{normalized_host}:{port}', '', '', ''))


async def forward_ollama(request: Request, db, token: str, path: str):
    """Authenticated and path-restricted OpenAI-compatible streaming relay.

    Backend only; browser JavaScript never receives the internal token and
    never performs a direct request to the Ollama endpoint.
    """
    header = request.headers.get('authorization', '')
    actual = header[7:] if header.startswith('Bearer ') else ''
    if not token or not hmac.compare_digest(actual, token):
        raise HTTPException(403, 'Docker Agent provider authentication required')
    if (request.method, path) not in ALLOWED_METHOD_PATH:
        raise HTTPException(404, 'Unsupported Ollama API endpoint')
    row = db.one("SELECT value FROM settings WHERE key='llm'")
    try:
        settings = json.loads(row['value']) if row else {}
        base = normalize_ollama_base_url(settings.get('ollama_base_url'))
    except (ValueError, TypeError, KeyError):
        raise HTTPException(503, 'Saved Ollama endpoint is invalid')
    # Never forward incoming Authorization header, cookies, arbitrary paths or
    # redirects to an operator-selected model server.
    target = f'{base}/v1/{path}'
    if request.method == 'POST':
        body = await request.body()
        if len(body) > 300_000:
            raise HTTPException(413, 'Ollama request too large')
    else:
        body = b''
    client = httpx.AsyncClient(timeout=httpx.Timeout(connect=8, read=180, write=20, pool=8),
                               trust_env=False, follow_redirects=False)
    try:
        upstream_req = client.build_request(request.method, target,
                                            content=body if request.method=='POST' else None,
                                            headers={'content-type': 'application/json',
                                                     'accept': 'text/event-stream, application/json',
                                                     'accept-encoding': 'identity'})
        upstream = await client.send(upstream_req, stream=True)
    except httpx.HTTPError:
        await client.aclose()
        raise HTTPException(502, 'Ollama 서버에 연결할 수 없습니다. Docker 컨테이너에서 주소와 포트를 확인하세요.')

    async def close():
        await upstream.aclose()
        await client.aclose()

    content_type = upstream.headers.get('content-type', 'application/json')
    return StreamingResponse(upstream.aiter_bytes(), status_code=upstream.status_code,
                             media_type=content_type.split(';')[0],
                             background=BackgroundTask(close),
                             headers={'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no'})
