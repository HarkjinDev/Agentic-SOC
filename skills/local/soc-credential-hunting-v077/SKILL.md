---
name: soc-credential-hunting-v077
description: Identity credential abuse threat hunting and hypothesis-driven review
domain: identity
metadata:
  version: 0.7.7
  incident_classes:
  - Intrusions
  - Intrusion Attempts
  first_capabilities:
  - threat-hunting
  - reporting
tags:
- threat hunting
- hunting hypothesis
- identity
- authentication
- lateral movement
- incident report
---
# soc-credential-hunting-v077 (read-only guidance)

- Propose concrete, falsifiable identity hunt hypotheses from prior evidence.
- Scope further telemetry collection as follow-up when it is not present.
- Do not treat a two-failure-one-success sequence as credential compromise or lateral movement.
