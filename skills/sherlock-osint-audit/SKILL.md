---
name: sherlock-osint-audit
description: >-
  Runbook for authorized OSINT username discovery, anti-false-positive verification,
  cross-platform handle correlation, and interactive HTML/Markdown reporting using
  sherlock-agent (sherlock-project + LangGraph + MCP). Activate when auditing a
  username, brand handle, or digital footprint across public social platforms.
---

# Sherlock OSINT Audit & Verification Runbook

## 1. Scope & Safety Pre-Flight
1. Confirm the audit target is defensive (self-audit, brand protection, or explicitly authorized research).
2. Keep NSFW sites excluded by default (`include_nsfw=False`) unless the user explicitly opts in.
3. Respect timeouts and rate limits (`timeout=12`–`15s`); never bypass WAFs, CAPTCHAs, or login walls.

## 2. 5-Stage Autonomous Workflow (LangGraph Pipeline)
1. **Plan (`plan_investigation`):** Normalize target handle(s), validate safe username characters, and optionally generate defensive handle variants (`user`, `user_`, `user.dev`) only when requested.
2. **Discover (`run_sherlock_scan`):** Invoke `sherlock-project` on either a focused high-signal platform subset (`--site`) for rapid checks or the full 400+ site catalog for deep audits.
3. **Verify (`verify_and_correlate`):** Inspect each candidate hit for soft-404s, redirect-to-login anomalies, WAF blocks, and public OpenGraph/title metadata (`<title>`, `og:title`, `og:description`) to assign confidence (`high`, `medium`, `low`, `likely_false_positive`).
4. **Correlate & Score (`risk_and_footprint_analysis`):** Group verified hits by platform category (`Developer`, `Social`, `Media`, `Gaming`, `Business`, `Community`), compute cross-platform identity overlap signals (shared display names/bio tokens), and calculate a `0–100` Digital Footprint Exposure Score.
5. **Report (`generate_report`):** Emit auditable `report.json`, `report.md`, and standalone interactive `report.html` (filterable by confidence and category).

## 3. MCP Tool Usage
- Quick targeted check: `sherlock_scan_username(username="...", sites=["GitHub","GitLab","Reddit","X","LinkedIn"], verify=True)`
- Full autonomous LangGraph audit & correlation: `sherlock_correlate_usernames(usernames=["..."], sites=[...], verify=True, save_html=True)`
- Re-check suspicious hits: `sherlock_verify_profiles(profiles=[{"site": "...", "url": "..."}], username="...")`
- Browse supported sites: `sherlock_list_sites(query="git")`

## 4. Reporting Standards
- Always distinguish **Verified Public Presence** from **Likely False Positives** and **WAF/Login Blocked (`unverified_blocked`)**.
- State explicitly that matching usernames across platforms can belong to different individuals unless corroborated by shared public bio/links.
