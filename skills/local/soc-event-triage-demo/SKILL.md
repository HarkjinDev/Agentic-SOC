---
name: soc-event-triage-demo
description: Review supplied security events, label confirmed observations and explicitly record missing telemetry.
metadata:
  version: "0.1"
tags: [triage, soc, event]
---
# SOC Event Triage (project-authored demo Skill)
1. Extract factual fields from the event. Cite evidence IDs.
2. Label uncorroborated inferences as hypotheses.
3. Estimate priority from stated context; if context is absent, say unknown.
4. Escalate only with justification. Never suggest an automated disruptive response.
