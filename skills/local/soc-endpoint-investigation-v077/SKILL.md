---
name: soc-endpoint-investigation-v077
description: Endpoint Windows process EDR evidence investigation with incident correlation
  and root cause validation
domain: endpoint
metadata:
  version: 0.7.7
  first_capabilities:
  - specialized-investigation
  - root-cause
  - incident-correlation
tags:
- endpoint
- edr
- windows
- process
- evidence collection
- hypothesis validation
- root cause analysis
- correlation
---
# Endpoint Investigation

- Use supplied Windows 4688/EDR/OSSEC event IDs and source-scoped process data.
- Trace parent-child relationships only when backed by process GUID/PID and timestamps.
- Avoid declaring execution chains or compromise without corroboration.
- Analyze read-only; do not execute commands, enrichment, or remediation.
