<div align="center">

# 🕵️‍♂️ Sherlock Agent — AI Agent Harness, LangGraph OSINT Auditor & MCP Server

**Autonomous OSINT Agent Harness powered by [`sherlock-project`](https://github.com/sherlock-project/sherlock) + LangGraph + Anti-False-Positive Verifier + MCP Server + On-Demand Web UI**

*Connect any **LLM**, **Model**, **AI Agent**, or **Agent Harness** (Antigravity, Claude Desktop/Code, OpenAI Codex CLI, Hermes, Cursor, Windsurf, DeepSeek) to audited public username discovery across **400+ platforms**.*

<p>
  <img src="https://img.shields.io/badge/Sherlock-v0.16.2_(400%2B_Sites)-10B981?style=flat-square&labelColor=0B0F14" alt="Sherlock" />
  <img src="https://img.shields.io/badge/LangGraph-Autonomous_5--Stage_Pipeline-38BDF8?style=flat-square&labelColor=0B0F14" alt="LangGraph" />
  <img src="https://img.shields.io/badge/MCP-JSON--RPC_2.0_Stdio-D4B277?style=flat-square&labelColor=0B0F14" alt="MCP" />
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&labelColor=0B0F14" alt="Python" />
  <img src="https://img.shields.io/badge/License-MIT-F6F3EC?style=flat-square&labelColor=0B0F14" alt="MIT" />
</p>

</div>

---

## ✨ Why Sherlock Agent?

Raw username checkers produce noisy false positives (soft-404s returning HTTP 200, homepage redirects, login walls). **Sherlock Agent** wraps `sherlock-project` inside a **3-layer Agent Harness** (inspired by LangChain Deep Agents & Context Engineering):

1. **Layer 1 — Operational Rules (`AGENTS.md`):** Enforces authorized/defensive OSINT, zero WAF/CAPTCHA bypass, and mandatory false-positive verification.
2. **Layer 2 — On-Demand Skill (`skills/sherlock-osint-audit/SKILL.md`):** Progressive-disclosure runbook loaded only during audits.
3. **Layer 3 — Autonomous LangGraph Workflow + MCP Server:**
   - **Plan** target handles & optional defensive handle variants (`_`, `.`, `-`).
   - **Discover** accounts across 25 high-signal platforms (fast) or the full 400+ `sherlock-project` catalog.
   - **Verify** every hit concurrently (filters HTTP 404s, soft-404s, root redirects; honestly labels WAF/login walls as `unverified_blocked`; extracts public `<title>` / `og:title` / `og:description`).
   - **Correlate & Score** cross-platform handle reuse, shared public metadata tokens, category clusters, and a `0–100` Digital Footprint Exposure Score.
   - **Report** standalone interactive HTML (filterable, zero CDN), Markdown, and JSON.

```mermaid
flowchart LR
    U["LLM / Agent Harness / CLI / Web UI"] --> P["1. Plan Investigation\n(sanitize + handle variants)"]
    P --> S["2. Sherlock Scan\n(sherlock-project 400+ sites)"]
    S --> V["3. Anti-False-Positive Verifier\n(soft-404, WAF, OpenGraph)"]
    V --> C["4. Correlator & Risk Scorer\n(shared tokens, clusters, 0-100)"]
    C --> R["5. Report Bundle\n(Interactive HTML + MD + JSON)"]
```

---

## 🚀 Quick Start

```bash
git clone https://github.com/Esauromano/sherlock-agent.git
cd sherlock-agent
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"
```

### 1. CLI (Fast High-Signal Audit + Interactive HTML Report)
```bash
# Fast 25 high-signal platforms + anti-false-positive verification + HTML/MD/JSON report
.venv/bin/sherlock-agent scan esauromano --out-dir ./reports

# Targeted platforms
.venv/bin/sherlock-agent scan esauromano --site GitHub --site GitLab --site PyPI

# Full 400+ catalog + defensive handle variants
.venv/bin/sherlock-agent correlate esauromano --full --variants --out-dir ./reports
```

### 2. On-Demand Local Web UI
```bash
.venv/bin/sherlock-agent web --port 8765
# Open http://127.0.0.1:8765 (press Ctrl+C to shut down and keep RAM free)
```

### 3. MCP Server (Antigravity, Claude Desktop/Code, Codex, Hermes, Cursor, DeepSeek)
Add to your MCP config (`~/.gemini/config/mcp_config.json`, `claude_desktop_config.json`, etc.):
```json
{
  "mcpServers": {
    "sherlock-agent": {
      "command": "/ABSOLUTE/PATH/TO/sherlock-agent/launcher_mcp.sh",
      "args": []
    }
  }
}
```

**Exposed MCP Tools (4):**
| Tool | Purpose |
| :--- | :--- |
| `sherlock_scan_username` | Audited single-handle scan (fast 25-site preset or full 400+ catalog) with verification & optional HTML report |
| `sherlock_correlate_usernames` | Multi-handle autonomous LangGraph workflow with cross-platform correlation & 0–100 exposure score |
| `sherlock_verify_profiles` | Independent anti-false-positive verification & metadata correlation on candidate profile URLs |
| `sherlock_list_sites` | Search/list the 400+ platforms in the bundled `sherlock-project` catalog |

---

## 🛡️ Responsible Use & Security
- Designed strictly for **defensive digital-footprint auditing**, brand/handle protection, and explicitly authorized OSINT research on public URLs.
- **No WAF or CAPTCHA bypass:** Rate-limited or login-gated platforms are reported transparently as `unverified_blocked` for optional manual review.
- **Zero-trust attribution:** Matching usernames across platforms do not prove identical real-world ownership without corroborating public metadata.

## 🧪 Tests
```bash
.venv/bin/pytest -v
```

## 📄 License
MIT License — Built on top of the open-source [`sherlock-project`](https://github.com/sherlock-project/sherlock).
