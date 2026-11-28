"""Optional pySigma semantic rule validation; no conversion or SIEM deployment."""
from .sigma_lint import sigma_lint


def dependency_available():
    try:
        from sigma.collection import SigmaCollection  # noqa: F401
        return True
    except ImportError:
        return False


def sigma_validate(rule):
    structural = sigma_lint(rule)
    if structural['status'] != 'completed':
        return {'tool':'sigma_validate','status':'invalid','mode':'structural',
                'errors':structural['errors'],'warnings':structural['warnings'],
                'limitations':'Rule is not deployable; backend conversion and sample log matching were not executed.'}
    try:
        from sigma.collection import SigmaCollection
    except ImportError:
        return {'tool':'sigma_validate','status':'unavailable','mode':'dependency_missing',
                'errors':['pySigma is not installed'],'warnings':[],
                'limitations':'No semantic validation was performed. Install the pinned pySigma dependency to enable this tool.'}
    try:
        collection=SigmaCollection.from_yaml(rule)
        if not collection.rules:
            return {'tool':'sigma_validate','status':'invalid','mode':'pysigma_semantics',
                    'errors':['No Sigma rules parsed'], 'warnings':[]}
    except Exception as exc:
        # Surface only exception class; source/YAML and arbitrary text must not leak.
        return {'tool':'sigma_validate','status':'invalid','mode':'pysigma_semantics',
                'errors':[f'pySigma validation error ({type(exc).__name__})'], 'warnings':[]}
    return {'tool':'sigma_validate','status':'completed','mode':'pysigma_semantics',
            'rule_count':len(collection.rules),'errors':[],'warnings':structural['warnings'],
            'limitations':'pySigma parse/condition checks only. No target backend conversion, event matching, or rule deployment.'}
