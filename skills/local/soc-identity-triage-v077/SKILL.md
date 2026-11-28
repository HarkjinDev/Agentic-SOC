---
name: soc-identity-triage-v077
description: Authentication event qualification and identity alert triage
domain: identity
metadata:
  version: 0.7.7
  incident_classes:
  - Intrusion Attempts
  first_capabilities:
  - event-qualification
  - incident-intake-triage
  - context-enrichment
tags:
- authentication
- login
- windows event
- triage
- alert validation
- event analysis
- identity context
---
# soc-identity-triage-v077 (read-only guidance)

- Qualify Windows authentication 4624/4625 without assuming attacker intent.
- Compare account, source IP, Logon Type and timestamp when present; missing fields stay unknown.
- Separate two failures followed by success from proven brute force, password spray or credential stuffing.
- State competing service-account retry hypotheses and request only permitted read-only analysis.
- Cite evt IDs and do not invent source enrichment or post-login process evidence.
