---
name: soc-identity-investigation-v077
description: Windows identity incident investigation and root cause hypothesis validation
domain: identity
metadata:
  version: 0.7.7
  incident_classes:
  - Intrusion Attempts
  - Intrusions
  first_capabilities:
  - evidence-collection
  - root-cause
  - specialized-investigation
tags:
- identity
- windows event
- authentication
- evidence collection
- hypothesis validation
- root cause analysis
- login
---
# soc-identity-investigation-v077 (read-only guidance)

- Validate L1 identity hypotheses using logon type, source host, process and baseline when supplied.
- Evaluate service-account password rotation versus attack; separate suspicious sequence and proven compromise.
- Do not request absent process telemetry from an analyzer that can only read supplied events.
- Specify additional *external-to-case* evidence as human follow-up.
