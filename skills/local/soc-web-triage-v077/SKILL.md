---
name: soc-web-triage-v077
description: Web HTTP security event qualification and request anomaly triage
domain: web
metadata:
  version: 0.7.7
  incident_classes:
  - Intrusion Attempts
  first_capabilities:
  - event-qualification
  - incident-intake-triage
tags:
- web
- http
- waf
- triage
- alert validation
- path traversal
- sql injection
---
# soc-web-triage-v077 (read-only guidance)

- Identify request patterns, encoded payloads, status and response size.
- Treat HTTP 200 as response status only, not proof of exploitation.
- Request permitted web analyzer when raw access logs exist; cite exact lines.
