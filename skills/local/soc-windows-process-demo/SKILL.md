---
name: soc-windows-process-demo
description: Investigate Windows Security 4688 process creation, 4624 logons and 4672 privileges with identity, host and process evidence.
metadata:
  version: "0.1"
tags: [windows, process, 4688, 4624, 4672, investigation]
---
# Windows Process Investigation (read-only guidance)
- Identify process name, parent process and process ID from allowlisted Fact fields; cite event IDs.
- Do not infer process lineage, successful compromise or time proximity without LogonID, host/session identity and precise timestamps.
- 4688 and 4624 on same account/host suggest a **candidate** correlation only; ask for EDR process tree, process hashes, LogonID and script-block logs.
- Distinguish service account execution from unauthorized activity using validated baselines.
- Mark each hypothesis supported, unverified or refuted, and cite traceable evidence IDs.
- No scripts, shell commands, outbound API calls or automated containment.
