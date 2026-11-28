"""Offline release tests: a clone must never reuse legacy volumes or ship secrets."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from scripts.check_install import check_install

ROOT = Path(__file__).resolve().parents[1]


def init_in(tmp_path: Path):
    root = tmp_path / 'checkout'
    (root / 'scripts').mkdir(parents=True)
    shutil.copy2(ROOT / 'scripts/init_env.py', root / 'scripts/init_env.py')
    result = subprocess.run([sys.executable, str(root / 'scripts/init_env.py')],
                            capture_output=True, text=True, check=True)
    return root, result.stdout


def parse_env(path: Path):
    return dict(line.split('=', 1) for line in path.read_text().splitlines()
                if line.strip() and not line.startswith('#') and '=' in line)


def test_fresh_install_uses_unique_compose_and_volume_names(tmp_path):
    a, stdout_a = init_in(tmp_path / 'first')
    b, stdout_b = init_in(tmp_path / 'second')
    first, second = parse_env(a / '.env'), parse_env(b / '.env')
    for key in ('SOC_COMPOSE_PROJECT', 'SOC_DATA_VOLUME', 'SOC_AGENT_SESSIONS_VOLUME',
                'SOC_OLLAMA_MODELS_VOLUME', 'SOC_ADMIN_TOKEN', 'DOCKER_AGENT_TOKEN',
                'SOC_CREDENTIAL_ENCRYPTION_KEY'):
        assert first[key] != second[key]
        assert first[key] and second[key]
        assert first[key] not in stdout_a
        assert second[key] not in stdout_b
    assert first['SOC_COMPOSE_PROJECT'].startswith('agentic-soc-')
    assert first['SOC_HTTP_PORT'] == '8000'
    if os.name != 'nt':
        assert (a / '.env').stat().st_mode & 0o777 == 0o600


def test_initializer_does_not_overwrite_existing_env(tmp_path):
    root, _ = init_in(tmp_path)
    path = root / '.env'
    before = path.read_bytes()
    subprocess.run([sys.executable, str(root / 'scripts/init_env.py')], check=True, capture_output=True)
    assert path.read_bytes() == before


def test_compose_refuses_legacy_volume_fallbacks():
    text = (ROOT / 'compose.yaml').read_text()
    assert 'SOC_COMPOSE_PROJECT:?' in text
    for key in ('SOC_DATA_VOLUME', 'SOC_AGENT_SESSIONS_VOLUME', 'SOC_OLLAMA_MODELS_VOLUME'):
        assert f'${{{key}:?' in text
    assert 'ai-soc-docker-agent-demo_' not in text
    assert '127.0.0.1:${SOC_HTTP_PORT:-8000}:8000' in text
    assert yaml.safe_load(text)['services']['soc-web']['ports']


def test_no_public_admin_token_and_runtime_vault_in_project():
    js = (ROOT / 'app/web/app.js').read_text()
    assert 'DEFAULT_PORTFOLIO_ADMIN_TOKEN' not in js
    assert "savedLocal||savedSession||''" in js
    assert 'configure_demo_admin.py' not in {p.name for p in (ROOT / 'scripts').iterdir()}
    assert (ROOT / 'data/.gitkeep').is_file()
    assert 'data/*' in (ROOT / '.gitignore').read_text()
    # The script must remain safe before AND after init_env.py creates .env.
    assert re.search(r'^\.env$', (ROOT / '.gitignore').read_text(), re.MULTILINE)
    if (ROOT / '.git').exists():
        assert subprocess.run(['git', 'check-ignore', '-q', '.env'], cwd=ROOT).returncode == 0


def test_check_install_happy_path_and_not_empty(monkeypatch):
    values = {
        '/api/health': {'status': 'ok', 'version': '1.0.2', 'indexed_skills': 834},
        '/api/cases': [],
        '/api/samples': ['portfolio-auth-003', 'portfolio-exfil-002', 'portfolio-identity-001'],
    }
    monkeypatch.setattr('scripts.check_install.fetch_json',
                        lambda url: next(val for suffix, val in values.items() if url.endswith(suffix)))
    assert check_install('http://127.0.0.1:8000', expect_empty=True)['cases'] == 0
    values['/api/cases'].append({'id': 'case-01'})
    assert check_install('http://localhost:8000')['cases'] == 1
    with pytest.raises(ValueError, match='zero cases'):
        check_install('http://127.0.0.1:8000', expect_empty=True)


def test_check_install_disallows_remote_targets():
    with pytest.raises(ValueError, match='Only http'):
        check_install('http://example.com:8000')
    with pytest.raises(ValueError, match='Only http'):
        check_install('https://127.0.0.1:8000')
    with pytest.raises(ValueError, match='Only http'):
        check_install('http://127.0.0.1:8000@malicious.invalid:80')


def test_ci_and_local_sources_only():
    assert (ROOT / '.github/workflows/ci.yml').is_file()
    assert not list(ROOT.glob('UPGRADE*.md'))
    # The public Pages portfolio is documentation, not a runtime credential source.
    assert (ROOT / 'portfolio/index.html').is_file()
    assert (ROOT / 'portfolio/Agentic_SOC_Architecture_Portfolio.html').is_file()
    assert (ROOT / 'portfolio/Agentic_SOC_Execution_Portfolio_Demo.html').is_file()
    assert {p.stem for p in (ROOT/'samples').glob('*.json')} == {
        'portfolio-identity-001', 'portfolio-exfil-002', 'portfolio-auth-003'}
