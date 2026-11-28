"""Offline Sigma structural lint. This is NOT pySigma semantic/backend validation."""
from datetime import date, datetime
import yaml


def sigma_lint(rule: str):
    if not isinstance(rule, str) or len(rule) > 40_000:
        raise ValueError('Sigma rule must be a string <= 40 KB')
    try:
        document = yaml.safe_load(rule)
    except yaml.YAMLError as exc:
        return {'status': 'invalid', 'mode': 'structure_only', 'errors': ['Invalid YAML syntax'], 'warnings': []}
    if not isinstance(document, dict):
        return {'status': 'invalid', 'mode': 'structure_only', 'errors': ['Expected one YAML mapping'], 'warnings': []}
    errors = []
    warnings = []
    for field in ('title', 'logsource', 'detection'):
        if field not in document:
            errors.append(f'Missing {field}')
    if 'title' in document and not isinstance(document['title'], str):
        errors.append('title must be a string')
    if 'logsource' in document and not isinstance(document['logsource'], dict):
        errors.append('logsource must be a mapping')
    detection = document.get('detection')
    if isinstance(detection, dict):
        if not isinstance(detection.get('condition'), str):
            errors.append('detection.condition must be a string')
        if not any(k != 'condition' for k in detection):
            errors.append('detection must declare at least one selection/filter')
    elif detection is not None:
        errors.append('detection must be a mapping')
    if 'id' not in document:
        warnings.append('No Sigma rule ID')
    if document.get('status') not in (None, 'experimental', 'test', 'stable', 'deprecated', 'unsupported'):
        warnings.append('Unrecognized Sigma status value')
    return {'status': 'invalid' if errors else 'completed', 'mode': 'structure_only',
            'errors': errors, 'warnings': warnings,
            'note': 'Structural checks only. Validate with pySigma and a target backend before deployment.'}
