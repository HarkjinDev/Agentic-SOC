"""Fail-closed application guard. No response action is executable yet."""
from enum import Enum

class Decision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"

READ_TOOLS = frozenset({"siem.search", "ti.lookup", "graph.query", "sigma.validate"})
APPROVAL_TOOLS = frozenset({"sigma.deploy", "ip.block", "endpoint.isolate"})

def evaluate(tool: str) -> Decision:
    if tool in READ_TOOLS:
        return Decision.ALLOW
    if tool in APPROVAL_TOOLS:
        return Decision.ASK
    return Decision.DENY
