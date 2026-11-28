#!/usr/bin/env python3
"""Read-only portfolio sample smoke check. Does not contact Gemini or other APIs."""
import json
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.tools.portfolio_scenarios import identity_access_review, exfil_transfer_review, password_spray_review
from app.core.attack_mapping import derive_attack_candidates

CHECKS=[('portfolio-identity-001',identity_access_review),('portfolio-exfil-002',exfil_transfer_review),('portfolio-auth-003',password_spray_review)]
for stem, fn in CHECKS:
    event=json.loads((ROOT/'samples'/f'{stem}.json').read_text(encoding='utf-8'))
    result=fn(event['events'])
    assert result['status']=='completed' and result['pattern_count']==1, (stem,result)
    pattern=result['patterns'][0]
    assert all(x in {r['id'] for r in event['events']} for x in pattern['evidence_refs'])
    findings={'evidence_refs':pattern['evidence_refs']}
    mappings,_=derive_attack_candidates(event,findings,ROOT/'attack-data')
    print(json.dumps({'sample':stem,'events':len(event['events']),'tool':result['tool'],
        'candidate_patterns':result['pattern_count'],'cited_events':len(pattern['evidence_refs']),
        'attack_candidate_ids':[x['id'] for x in mappings],
        'disclaimer':'offline, supplied synthetic data; not live incident or model verification'},ensure_ascii=False))
print('PASS: all three offline evidence-tool scenarios')
