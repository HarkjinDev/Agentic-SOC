---
name: soc-multisource-correlation-demo
description: Correlate network traffic from EDR, WAF, firewall, IDS/IPS, DNS, Proxy and Linux incident telemetry conservatively using source provenance.
metadata:
  version: "0.1"
tags: [edr, waf, firewall, ids, dns, proxy, linux, network, traffic, endpoint, correlation, investigation]
---
# Multi-Sensor Correlation (read-only guidance)
- Normalize source types, IP fields, actions, timestamps and evidence IDs; cite original event IDs.
- Shared IP is **not** common identity (NAT, proxies and shared hosts); do not claim a single actor.
- Separate sensor alert or block action from demonstrated exploitation or execution.
- Check clock synchronization, asset identity and process/connection linkage before proposing a chain.
- Mark competing hypotheses supported, unverified or refuted with specific evidence and missing telemetry.
- No active scanning, native tool execution or response changes.
