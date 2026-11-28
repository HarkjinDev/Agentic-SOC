"""Minimal Docker Agent native API client. No native tool execution is authorized."""
import asyncio
import json
import os
import re
import time

import httpx

from ..models import AnalysisResult


class AgentRuntimeError(RuntimeError):
    def __init__(self, message: str, *, error_type: str = 'AgentRuntimeError'):
        super().__init__(message)
        self.error_type = error_type


def _bounded_env_seconds(name: str, default: int, minimum: int, maximum: int) -> int:
    # Missing, malformed and unsafe values fail to a safe bounded default.
    try:
        value = int(os.environ.get(name, str(default)))
    except (ValueError, TypeError):
        return default
    return value if minimum <= value <= maximum else default


def _single_object_payload(raw: str) -> tuple[str, list[str]]:
    """Extract ONE complete JSON object; never infer missing content or choose
    between multiple objects. Container prose is discarded, not trusted.
    """
    source = raw.strip().lstrip('\ufeff').strip()
    edits = []
    fenced = re.fullmatch(r'```(?:json)?[ \t]*\r?\n(.*?)\r?\n```', source, re.I | re.S)
    if fenced:
        source = fenced.group(1).strip()
        edits.append('single_json_fence_removed')
    if source.startswith('{') and source.endswith('}'):
        return source, edits
    # A single complete object may appear under a short explanatory preface.
    # Never use a regex {.*} because nested strings/braces are not safe to match.
    start = source.find('{')
    if start < 0 or start > 200:
        return source, edits
    depth = 0
    in_string = False
    escaped = False
    end = None
    for i in range(start, len(source)):
        c = source[i]
        if in_string:
            if escaped:
                escaped = False
            elif c == '\\':
                escaped = True
            elif c == '"':
                in_string = False
            continue
        if c == '"':
            in_string = True
        elif c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    if end is None or len(source) - end > 200:
        return source, edits
    prefix, suffix = source[:start].strip(), source[end:].strip()
    # Reject multiple structured outputs, nested fences, and stray JSON arrays.
    if any(x in prefix + suffix for x in ('{', '}', '[', ']', '```')):
        return source, edits
    if not (prefix or suffix):
        return source[start:end], edits
    edits.append('single_object_extracted')
    return source[start:end], edits


def _repair_json_punctuation(source: str) -> tuple[str, list[str]]:
    """Conservative, lexical-only fixes: trailing commas and literal newlines
    inside quoted JSON strings. Never fabricate keys, arrays, braces or values.
    """
    output = []
    in_string = False
    escaped = False
    comma_fixed = False
    controls_fixed = False
    for i, char in enumerate(source):
        if in_string:
            if escaped:
                output.append(char)
                escaped = False
            elif char == '\\':
                output.append(char)
                escaped = True
            elif char == '"':
                output.append(char)
                in_string = False
            elif char in '\r\n\t':
                output.append({'\r':'\\r','\n':'\\n','\t':'\\t'}[char])
                controls_fixed = True
            else:
                output.append(char)
            continue
        if char == '"':
            in_string = True
        if char == ',':
            j = i + 1
            while j < len(source) and source[j] in ' \t\r\n':
                j += 1
            if j < len(source) and source[j] in '}]':
                comma_fixed = True
                continue
        output.append(char)
    edits = []
    if comma_fixed:
        edits.append('trailing_comma_removed')
    if controls_fixed:
        edits.append('quoted_control_character_escaped')
    return ''.join(output), edits


def parse_model_json(raw: str) -> tuple[dict, list[str]]:
    """Return a fully parsed object or fail closed with a safe diagnostic.

    No model response text is saved by the parser, and schema/evidence checks
    still run in the caller. A truncated object is NEVER completed artificially.
    """
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 60_000:
        raise AgentRuntimeError('Empty or oversized JSON model response', error_type='MODEL_INVALID_JSON')
    candidate, changes = _single_object_payload(raw)
    def no_nonstandard_constants(value):
        raise ValueError('Non-JSON numeric constant rejected')
    try:
        data = json.loads(candidate, parse_constant=no_nonstandard_constants)
    except (json.JSONDecodeError, ValueError):
        corrected, lexical_changes = _repair_json_punctuation(candidate)
        if not lexical_changes:
            raise AgentRuntimeError('Invalid JSON in model response', error_type='MODEL_INVALID_JSON')
        try:
            data = json.loads(corrected, parse_constant=no_nonstandard_constants)
        except (json.JSONDecodeError, ValueError) as exc:
            raise AgentRuntimeError('Invalid JSON in model response', error_type='MODEL_INVALID_JSON') from exc
        changes.extend(lexical_changes)
    if not isinstance(data, dict):
        raise AgentRuntimeError('Expected a JSON object', error_type='MODEL_INVALID_SCHEMA')
    return data, changes


class DockerAgentClient:
    """One isolated session per call, native SSE; reject tool calls and incomplete streams."""

    def __init__(self, base_url: str, config_name: str, token: str = ''):
        self.base_url = base_url.rstrip('/')
        self.config_name = config_name
        self.headers = {'Authorization': f'Bearer {token}'} if token else {}
        self.credential_vault = None  # Optional runtime web-key routing, set by FastAPI
        # HTTPX read is an *inactivity* timeout between response chunks, not
        # the total time for a streamed model response. Never retry billed
        # LLM requests automatically when a timeout occurs.
        self.read_timeout_seconds = _bounded_env_seconds('SOC_AGENT_READ_TIMEOUT_SEC', 240, 30, 600)
        self.total_timeout_seconds = _bounded_env_seconds('SOC_AGENT_TOTAL_TIMEOUT_SEC', 360, 60, 900)
        # L2/L3 may perform deeper investigation than L1. Their defaults are
        # five minutes without SSE data, plus a seven-minute overall cap.
        # Overrides are resolved per call; never mutate shared client timeouts.

    def timeout_limits_for(self, agent_name: str) -> tuple[int, int]:
        role = agent_name.lower()
        if role not in {'l2', 'l3'}:
            return self.read_timeout_seconds, self.total_timeout_seconds
        read = _bounded_env_seconds(f'SOC_AGENT_{role.upper()}_READ_TIMEOUT_SEC', 300, 30, 600)
        total = _bounded_env_seconds(f'SOC_AGENT_{role.upper()}_TOTAL_TIMEOUT_SEC', 420, 60, 900)
        # End-to-end budget must exceed a single inactivity timeout.
        if total <= read:
            total = min(900, read + 60)
        return read, total

    async def check(self):
        async with httpx.AsyncClient(base_url=self.base_url, headers=self.headers, timeout=8) as client:
            ping = await client.get('/api/ping')
            ping.raise_for_status()
            agents = await client.get('/api/agents')
            agents.raise_for_status()
            names = [r.get('name') for r in agents.json()]
            return {'runtime_healthy': True, 'agents': names,
                    'configured_agent_present': self.config_name in names,
                    'note': 'This checks runtime availability, not model inference.'}

    async def call_json(self, agent_name: str, prompt: str, model: str, on_event=None):
        """Run one model request with role-specific idle-read and end-to-end limits."""
        read_seconds, total_seconds = self.timeout_limits_for(agent_name)
        try:
            async with asyncio.timeout(total_seconds):
                return await self._call_json_inner(agent_name, prompt, model, on_event, read_seconds)
        except httpx.ReadTimeout as exc:
            raise AgentRuntimeError(
                f'Docker Agent read timeout ({agent_name.upper()}): no HTTP response data within '
                f'{read_seconds}s. The model/provider or Agent may be stalled. '
                'Check Docker Agent logs and retry manually if appropriate.',
                error_type='ReadTimeout') from exc
        except TimeoutError as exc:
            raise AgentRuntimeError(
                f'Docker Agent total call timeout ({agent_name.upper()}) after {total_seconds}s. '
                'No automatic retry was made; the provider may have processed the request.',
                error_type='TotalTimeout') from exc
        except httpx.ConnectTimeout as exc:
            raise AgentRuntimeError('Docker Agent connection timeout (10s); check service connectivity.',
                                    error_type='ConnectTimeout') from exc
        except httpx.HTTPStatusError as exc:
            raise AgentRuntimeError(f'Docker Agent HTTP {exc.response.status_code} while starting a session.',
                                    error_type='HttpStatusError') from exc
        except httpx.RequestError as exc:
            raise AgentRuntimeError(f'Docker Agent HTTP transport error: {type(exc).__name__}.',
                                    error_type=type(exc).__name__) from exc

    async def _call_json_inner(self, agent_name: str, prompt: str, model: str, on_event=None, read_seconds=None):
        """Call a named agent and parse its JSON. Explicitly *no* native tools are allowed."""
        if agent_name not in {'root', 'l1', 'l2', 'l3'}:
            raise AgentRuntimeError('Unrecognized agent')
        if read_seconds is None:
            read_seconds, _ = self.timeout_limits_for(agent_name)
        timeout = httpx.Timeout(connect=10, read=read_seconds, write=15, pool=10)
        checkpoint_start = time.monotonic()
        checkpoints_sent = set()
        def checkpoint(milestone):
            if milestone not in checkpoints_sent and on_event:
                checkpoints_sent.add(milestone)
                on_event({'type':'latency_checkpoint', 'details': {
                    'milestone':milestone,
                    'elapsed_ms':int((time.monotonic()-checkpoint_start)*1000)}})
        async with httpx.AsyncClient(base_url=self.base_url, timeout=timeout, headers=self.headers) as client:
            response = await client.post('/api/sessions', json={'title': f'SOC {agent_name} analysis'})
            response.raise_for_status()
            sid = response.json()['id']
            checkpoint('session_ready')
            url = f'/api/sessions/{sid}/agent/{self.config_name}/{agent_name}'
            payload = {'messages': [{'role': 'user', 'content': prompt}]}
            if model:
                payload['model'] = self.credential_vault.route_model(model) if self.credential_vault else model
            collected = []
            finished = False
            async with client.stream('POST', url, json=payload) as stream:
                checkpoint('response_headers')
                if stream.status_code >= 400:
                    body = (await stream.aread()).decode(errors='replace')[:800]
                    raise AgentRuntimeError(f'Docker Agent HTTP {stream.status_code}: {body}')
                async for line in stream.aiter_lines():
                    if not line.startswith('data:'):
                        continue
                    try:
                        event = json.loads(line[5:].strip())
                    except (ValueError, TypeError):
                        continue
                    kind = event.get('type', '')
                    if kind == 'agent_choice':
                        checkpoint('first_model_content')
                        collected.append(str(event.get('content', '')))
                        if sum(map(len, collected)) > 60_000:
                            raise AgentRuntimeError('Output exceeds 60 KB limit')
                    if kind in {'tool_call_confirmation', 'tool_call', 'partial_tool_call', 'tool_call_output'}:
                        raise AgentRuntimeError('Docker Agent attempted a native tool call; execution is prohibited in this demo')
                    if kind == 'error':
                        raise AgentRuntimeError('Docker Agent error: ' + str(event.get('message', ''))[:250])
                    if kind in {'budget_exceeded'}:
                        raise AgentRuntimeError('Docker Agent exceeded the configured budget')
                    if kind == 'stream_stopped':
                        reason = event.get('finish_reason') or event.get('reason')
                        if reason in {'length', 'max_iterations', 'refusal', 'budget_exceeded'}:
                            raise AgentRuntimeError(f'Incomplete agent response: {reason}')
                        finished = True
                    if on_event and kind in {'stream_started', 'stream_stopped', 'token_usage', 'budget_usage'}:
                        on_event({'type': kind, 'details': {k: v for k, v in event.items()
                                 if k in {'type', 'agent_name', 'finish_reason', 'reason', 'usage', 'session_id'}}})
            if not finished:
                raise AgentRuntimeError('Docker Agent stream ended without stream_stopped')
        output = ''.join(collected).strip()
        if not output:
            raise AgentRuntimeError('Docker Agent returned no response text')
        data, normalizations = parse_model_json(output)
        if normalizations and on_event:
            on_event({'type':'json_format_normalized', 'details': {
                'methods':normalizations, 'scope':'syntax_only',
                'output_bytes':len(output.encode('utf-8')),
                'validation':'schema_and_evidence_still_required'}})
        return data

    async def call(self, level: str, prompt: str, model: str, on_event=None):
        if level not in {'L1', 'L2', 'L3'}:
            raise AgentRuntimeError('Invalid level')
        data = await self.call_json(level.lower(), prompt, model, on_event=on_event)
        # Never silently rewrite a conflicting agent ID or a non-successful status.
        if data.get('agent') != level or data.get('status') != 'completed':
            raise AgentRuntimeError('Invalid agent identity or completion status in model output')
        return AnalysisResult.model_validate(data).model_dump()

    async def plan(self, prompt: str, model: str, on_event=None):
        data = await self.call_json('root', prompt, model, on_event=on_event)
        levels = data.get('levels')
        if not isinstance(levels, list) or not levels or len(levels) > 3:
            raise AgentRuntimeError('Coordinator must return 1–3 stages')
        if levels not in (['L1'], ['L1', 'L2'], ['L1', 'L2', 'L3']):
            raise AgentRuntimeError('Coordinator plan violates staged escalation policy')
        reason = data.get('reason')
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise AgentRuntimeError('Coordinator returned no valid selection reason')
        return {'levels': levels, 'reason': reason, 'max_steps': 3}


    # Dedicated ROOT Agentic SOC stage planner (not the legacy plan() schema).
    async def plan_skills(self, prompt: str, model: str, on_event=None, *, stage: str, candidates: list[str]):
        if stage not in ('initial', 'after_l1', 'after_l2'):
            raise AgentRuntimeError('Invalid ROOT planning stage', error_type='ROOT_INVALID_STAGE')
        data = await self.call_json('root', prompt, model, on_event=on_event)
        next_agent = {'initial': 'L1', 'after_l1': 'L2', 'after_l2': 'L3'}[stage]
        if data.get('next_agent') != next_agent:
            raise AgentRuntimeError('ROOT next_agent violates stage sequence', error_type='ROOT_WRONG_NEXT_AGENT')
        selected = data.get('recommended_skills')
        if not isinstance(selected, list) or len(selected) > 3 or any(
            not isinstance(name, str) or name not in candidates for name in selected
        ) or len(selected) != len(set(selected)):
            raise AgentRuntimeError('ROOT recommended an unknown, duplicate, or excessive Skill', error_type='ROOT_INVALID_SKILL_SELECTION')
        objective = data.get('objective')
        reason = data.get('reason')
        if not isinstance(objective, str) or not objective.strip() or len(objective) > 600:
            raise AgentRuntimeError('ROOT objective is missing or exceeds its bound', error_type='ROOT_INVALID_OBJECTIVE')
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 800:
            raise AgentRuntimeError('ROOT rationale is missing or exceeds its bound', error_type='ROOT_INVALID_REASON')
        required = data.get('required_evidence', [])
        if (not isinstance(required, list) or len(required) > 6 or any(
            not isinstance(x, str) or len(x) > 200 for x in required)):
            raise AgentRuntimeError('ROOT required_evidence list is invalid', error_type='ROOT_INVALID_REQUIRED_EVIDENCE')
        execute = data.get('execute', True)
        if not isinstance(execute, bool) or (stage != 'after_l2' and not execute):
            raise AgentRuntimeError('ROOT cannot skip mandatory L1/L2', error_type='ROOT_INVALID_EXECUTE_POLICY')
        # Skipping L3 cannot be disguised as an instruction to perform a tool call.
        if stage == 'after_l2' and not execute and selected:
            raise AgentRuntimeError('Skipped L3 must not have selected Skills', error_type='ROOT_L3_SKIP_WITH_SKILLS')
        return {'stage':stage,'next_agent':next_agent,'recommended_skills':selected,
                'objective':objective,'required_evidence':required,'reason':reason,'execute':execute}
