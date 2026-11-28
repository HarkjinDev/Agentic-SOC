---
name: soc-network-investigation-v077
description: Network and endpoint cross incident correlation investigation
domain: network
metadata:
  version: 0.7.7
  incident_classes:
  - Intrusion Attempts
  - Malicious Code
  first_capabilities:
  - incident-correlation
  - scope-priority-refinement
tags:
- network
- firewall
- edr
- multi-source analysis
- correlation
- scope assessment
- event timeline
---
# soc-network-investigation-v077 (read-only guidance)

- Correlate independent sensor types only when each source is actually supplied.
- Never imply independent corroboration from multiple events of one source.
- Distinguish correlation candidates from proof of the same actor or successful compromise.
