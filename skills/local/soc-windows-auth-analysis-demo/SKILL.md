---
name: soc-windows-auth-analysis-demo
description: Investigate Windows Security Event ID 4624 and 4625 authentication events, repeated failures followed by success, identity, and account access.
metadata:
  version: "0.1"
tags: [windows, authentication, identity, 4624, 4625, login, investigation]
---
# Windows Authentication Investigation (project-authored local Skill)

Use supplied Windows Security 4624 (logon success) and 4625 (logon failure) events only.
- Normalize evidence ID, account, source IP, target host, logon type, recorded time, event outcome. Cite original evt-N IDs, not guesses.
- Distinguish an observed failure→failure→success sequence from a verified compromise. Two failures are insufficient on their own to prove brute force. If timestamps are absent, do not describe requests as rapid or immediate.
- Compare account and source identity, legitimate service-account retries, password rotation or synchronization with credential guessing.
- Obtain Logon Type, Logon Process, Authentication Package, WorkstationName, source port, target host, adjacent 4768/4769/4771/4776 events, and 4688/EDR post-logon activity before concluding.
- ATT&CK T1110/T1110.001 are hypotheses only; do not assert T1110.003 password spraying from one account or T1110.004 credential stuffing without leaked-credential evidence.
- For L2, add new verification logic beyond L1, prioritize required evidence, and preserve low confidence when telemetry is insufficient.
- Do not request external API calls, execute scripts, access host files or initiate response actions. Guidance only.
