---
name: soc-web-log-analysis-demo
description: Investigate Apache Nginx HTTP access logs for traversal, suspicious paths and unusual status codes.
metadata:
  version: "0.1"
tags: [web, http, apache, nginx, logs, investigation]
---
# Web Log Investigation (project-authored demo Skill)
Use only included HTTP logs. Preserve timestamp, IP, path and status. Tag traversal and LFI strings as indicators, not confirmed exploitation. If no response body or server file access exists, do not assert disclosure occurred.
