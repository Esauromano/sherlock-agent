# Sherlock Agent — Operational Rules (AGENTS.md)

## 1. Authorized & Defensive OSINT Only
- Use `sherlock-agent` strictly for defensive digital-footprint auditing, brand/handle protection, self-audits, or explicitly authorized investigations on **publicly accessible URLs**.
- Never use this agent for harassment, doxxing, credential stuffing, or unauthorized access.
- **Zero WAF/CAPTCHA bypass:** Never attempt to bypass anti-bot challenges, CAPTCHAs, login walls, or rate limits. When a site blocks verification with HTTP 403/429/WAF, record its status honestly as `unverified_blocked` instead of retrying aggressively.

## 2. Mandatory Anti-False-Positive Verification
- A raw hit from `sherlock` is **never** proof that an account belongs to the same real-world individual.
- Every investigation MUST pass through `verify_and_correlate` (`sherlock_agent.verifier`) before presenting conclusions:
  - Separate findings clearly into **High Confidence**, **Medium Confidence**, **Low / Unverified**, and **Likely False Positives** (parked pages, generic 200-OK soft-404s, login redirects).
  - Never fabricate bio details, emails, phone numbers, or real identities not explicitly present in public metadata.

## 3. Resource Hygiene & Progressive Disclosure
- Run the local FastAPI Web UI (`sherlock-agent web`) strictly **on demand** and shut it down when idle to keep RAM free.
- Load the full OSINT workflow runbook on demand from `skills/sherlock-osint-audit/SKILL.md` (progressive disclosure) rather than bloating the base system prompt.
