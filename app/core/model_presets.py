"""Default fresh-install Gemini role configuration.

L3 uses Flash-Lite rather than the older Hydrogen experiment. Models remain
operator-editable and every role must pass a live verification.
"""
from copy import deepcopy

VERIFIED_PRESET = {
    'provider': 'gemini',
    'model': 'gemini-3.1-flash-lite',
    'agent_models': {
        'ROOT': 'gemini/gemini-3.1-flash-lite',
        'L1': 'gemini/gemini-3.1-flash-lite',
        'L2': 'gemini/gemini-3.1-flash-lite',
        'L3': 'gemini/gemini-3.5-flash-lite',
    },
}

# These are user-reported live inference tests, not model-quality certifications.
USER_VERIFIED_ROLES = ['L1', 'L2', 'L3']


def tested_preset():
    return deepcopy(VERIFIED_PRESET)
