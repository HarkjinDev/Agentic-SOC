"""Create a local-only Agentic SOC .env with secure random infrastructure tokens.

Does NOT create provider API keys; the web UI handles them. Existing .env is
never overwritten, including a previously configured v7 installation.
"""
import os
import base64
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
target = root / '.env'
if target.exists():
    print('Existing .env preserved; use the existing SOC_ADMIN_TOKEN and DOCKER_AGENT_TOKEN.')
else:
    fresh_id = secrets.token_hex(6)  # Unique volumes; never attach a legacy SOC database.
    content = ('# Local Agentic SOC v1.0.2. Do not commit this file.\n'
               f'SOC_ADMIN_TOKEN={secrets.token_urlsafe(32)}\n'
               f'DOCKER_AGENT_TOKEN={secrets.token_urlsafe(32)}\n'
               f'SOC_CREDENTIAL_ENCRYPTION_KEY={base64.urlsafe_b64encode(os.urandom(32)).decode()}\n'
               f'SOC_COMPOSE_PROJECT=agentic-soc-{fresh_id}\n'
               'SOC_HTTP_PORT=8000\n'
               f'SOC_DATA_VOLUME=agentic-soc-fresh-{fresh_id}-soc-data\n'
               f'SOC_AGENT_SESSIONS_VOLUME=agentic-soc-fresh-{fresh_id}-agent-sessions\n'
               f'SOC_OLLAMA_MODELS_VOLUME=agentic-soc-fresh-{fresh_id}-ollama-models\n'
               'SOC_ENGINE=docker-agent\n'
               'SOC_DEFAULT_MODEL=gemini/gemini-3.1-flash-lite\n'
               'SOC_JSON_RETRY_ONCE=1\n')
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(content)
    print('Local .env created with private admin/agent tokens and credential encryption key.')
    print('Fresh dedicated Docker volumes configured; old SQLite and agent sessions will NOT be mounted.')
    print('Open it locally to retrieve SOC_ADMIN_TOKEN for the Settings screen.')
