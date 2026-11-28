"""Current Agentic SOC v1.0.2 GitHub release smoke / safety checks (offline)."""
import json
from pathlib import Path
from time import monotonic, sleep
import pytest
import yaml
from app.tools.portfolio_scenarios import (
    identity_access_review, exfil_transfer_review, password_spray_review,
)

ROOT=Path(__file__).resolve().parents[1]
CASES={
    'portfolio-identity-001': identity_access_review,
    'portfolio-exfil-002': exfil_transfer_review,
    'portfolio-auth-003': password_spray_review,
}
ADMIN={'X-Admin-Token':'test-admin'}


def test_distribution_is_clean():
    assert {p.name for p in ROOT.glob('*.md')}=={'README.md'}
    assert {p.stem for p in (ROOT/'samples').glob('*.json')}==set(CASES)
    # A static Pages portfolio is part of the distribution; docs/ remains excluded.
    assert (ROOT/'portfolio/index.html').is_file()
    assert (ROOT/'portfolio/Agentic_SOC_Architecture_Portfolio.html').is_file()
    assert (ROOT/'portfolio/Agentic_SOC_Execution_Portfolio_Demo.html').is_file()
    assert not (ROOT/'docs').exists()
    assert not list(ROOT.glob('UPGRADE*.md'))
    assert {p.name for p in (ROOT/'scripts').iterdir() if p.is_file()} == {
        'init_env.py','check_install.py','smoke_portfolio_cases.py','sync_attack.py'}
    assert len(list((ROOT/'skills/upstream').rglob('SKILL.md')))==818
    assert (ROOT/'skills/upstream/source-lock.json').is_file()
    assert 'skills/upstream/*' not in (ROOT/'.gitignore').read_text()


def test_version_and_compose_configuration():
    import tomllib
    assert tomllib.loads((ROOT/'pyproject.toml').read_text())['project']['version']=='1.0.2'
    assert yaml.safe_load((ROOT/'compose.yaml').read_text())['name'].startswith('${SOC_COMPOSE_PROJECT:?')
    assert yaml.safe_load((ROOT/'agents/soc-agent.yaml').read_text())['agents']
    html=(ROOT/'app/web/index.html').read_text()
    assert 'v1.0.2' in html and '/assets/style.css?v=1.0.2' in html


def test_skill_snapshot_indexes_in_api(client):
    d=client.get('/api/health').json()
    assert d['version']=='1.0.2'
    assert d['upstream_skills']==818
    assert d['indexed_skills']>=834


@pytest.mark.parametrize('stem,fn',list(CASES.items()))
def test_synthetic_portfolio_tools_retain_single_pattern(stem,fn):
    event=json.loads((ROOT/'samples'/f'{stem}.json').read_text(encoding='utf-8'))
    result=fn(event['events'])
    assert result['status']=='completed' and result['pattern_count']==1
    assert set(result['patterns'][0]['evidence_refs']) <= {e['id'] for e in event['events']}


def test_sample_api_exposes_exact_three(client):
    assert set(client.get('/api/samples').json())==set(CASES)
    for stem in CASES:
        assert client.get(f'/api/samples/{stem}').status_code==200
    assert client.get('/api/samples/web-access').status_code==404


def test_admin_required_for_delete_and_unrelated_case_is_retained(client):
    a=client.post('/api/cases',json={'payload':{'title':'Delete me'}}).json()['id']
    b=client.post('/api/cases',json={'payload':{'title':'Keep me'}}).json()['id']
    assert client.delete(f'/api/cases/{a}').status_code==403
    assert client.delete(f'/api/cases/{a}',headers=ADMIN).status_code==200
    assert client.get(f'/api/cases/{a}').status_code==404
    assert client.get(f'/api/cases/{b}').status_code==200


def test_web_provider_key_is_write_only(client):
    secret='fake-openrouter-key-1234567890'
    assert client.put('/api/settings/credentials/openrouter',json={'api_key':secret}).status_code==403
    response=client.put('/api/settings/credentials/openrouter',headers=ADMIN,json={'api_key':secret})
    assert response.status_code==200
    assert secret not in response.text
    status=client.get('/api/settings/credentials',headers=ADMIN)
    assert status.status_code==200 and secret not in status.text
    assert status.json()['providers']['openrouter']['configured'] is True
    assert client.delete('/api/settings/credentials/openrouter',headers=ADMIN).status_code==200


def test_synthetic_demo_run_and_report_version(client):
    event=client.get('/api/samples/portfolio-identity-001').json()
    cid=client.post('/api/cases',json={'payload':event}).json()['id']
    response=client.post(f'/api/cases/{cid}/run',json={'engine':'demo','run_mode':'sequential','tool_mode':'hybrid'})
    assert response.status_code==202, response.text
    rid=response.json()['run_id']
    deadline=monotonic()+10
    while monotonic()<deadline:
        status=client.get(f'/api/runs/{rid}').json()['status']
        if status in ('completed','failed','cancelled'): break
        sleep(.05)
    assert status=='completed'
    result=client.get(f'/api/runs/{rid}/report.md')
    assert result.status_code==200 and 'Execution software version: `1.0.2`' in result.text


def test_scripts_and_upstream_are_read_only_by_default():
    policies=yaml.safe_load((ROOT/'skills/policies.yaml').read_text(encoding='utf-8'))['skills']
    assert policies['allow_direct_script_execution'] is False
    assert policies['default_enabled'] is False
    assert 'source-lock.json' in {p.name for p in (ROOT/'skills/upstream').iterdir() if p.is_file()}


def test_ui_keeps_case_management_and_provider_controls():
    html=(ROOT/'app/web/index.html').read_text(encoding='utf-8')
    for key in ('caseManageList','caseManageSearch','caseTabAnalyze','caseTabManage',
                'providerApiKey','saveApiKeyBtn','deleteApiKeyBtn','adminToken'):
        assert f'id="{key}"' in html
    assert 'ENISA/FIRST' not in html
