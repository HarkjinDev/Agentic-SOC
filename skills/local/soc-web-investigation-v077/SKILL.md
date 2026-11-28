---
name: soc-web-investigation-v077
description: Web intrusion investigation, exploitation validation and evidence collection
domain: web
metadata:
  version: 0.7.7
  incident_classes:
  - Intrusion Attempts
  first_capabilities:
  - evidence-collection
  - root-cause
  - specialized-investigation
tags:
- web
- http
- waf
- evidence collection
- exploitation validation
- investigation
- root cause analysis
---
# soc-web-investigation-v077 (read-only guidance)

- Test attack hypotheses against provided web evidence only; distinguish probe and file disclosure.
- Identify response-body, application audit, authentication and host logs needed to confirm impact.
- Avoid repeating L1 indicator descriptions without a new validation step.
