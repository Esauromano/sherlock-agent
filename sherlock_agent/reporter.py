"""Report generators (JSON, Markdown, and standalone interactive HTML) for Sherlock Agent."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .models import AuditReport


def render_markdown_report(report: AuditReport) -> str:
    lines = [
        f"# Sherlock OSINT Audit Report — {', '.join(report.usernames)}",
        "",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **Sherlock Version:** `{report.sherlock_version}`",
        f"- **Scope:** {report.sites_scope}",
        f"- **Exposure Score:** **{report.exposure_score}/100 ({report.exposure_level})**",
        f"- **Elapsed:** `{report.elapsed_seconds:.2f}s`",
        "",
        "## Executive Summary",
        report.executive_summary,
        "",
    ]

    if report.correlations:
        lines.append("## Cross-Platform Correlations")
        for c in report.correlations:
            lines.append(f"- **[{c.strength.upper()}] {c.kind}** (`{c.value}`): {c.note} — *{', '.join(c.sites)}*")
        lines.append("")

    lines.extend(
        [
            "## Verified Profiles",
            "",
            "| Confidence | Score | Username | Platform | Category | URL | Notes |",
            "| :--- | :---: | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for p in report.verified_profiles:
        notes = p.og_title or p.page_title or (p.reasons[0] if p.reasons else "")
        notes = notes.replace("|", "\\|")[:100]
        lines.append(
            f"| `{p.confidence}` | {int(p.confidence_score * 100)}% | `{p.username}` | **{p.site}** | {p.category} | {p.url_user} | {notes} |"
        )

    if report.recommendations:
        lines.extend(["", "## Defensive Recommendations"])
        for rec in report.recommendations:
            lines.append(f"- {rec}")

    if report.warnings:
        lines.extend(["", "## Warnings"])
        for w in report.warnings:
            lines.append(f"- {w}")

    lines.extend(
        [
            "",
            "---",
            "*Note: Username coincidence across public platforms does not by itself prove identical real-world ownership without corroborating metadata. Always verify WAF/login-gated hits manually.*",
        ]
    )
    return "\n".join(lines) + "\n"


def render_html_report(report: AuditReport) -> str:
    """Render a standalone, zero-CDN interactive HTML report with category & confidence filters."""
    data_json = json.dumps(report.to_dict(), ensure_ascii=False).replace("</", "<\\/")
    title_users = html.escape(", ".join(report.usernames))
    summary_esc = html.escape(report.executive_summary)
    scope_esc = html.escape(report.sites_scope)

    badge_color = {
        "High": "#ef4444",
        "Elevated": "#f59e0b",
        "Moderate": "#38bdf8",
        "Low": "#10b981",
    }.get(report.exposure_level, "#10b981")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Sherlock Agent Report — {title_users}</title>
<style>
  :root {{
    --bg: #0b0f14;
    --panel: #121821;
    --panel-2: #18212e;
    --border: #243041;
    --text: #e6edf3;
    --muted: #8b9bb4;
    --accent: #10b981;
    --gold: #d4b277;
    --high: #10b981;
    --med: #38bdf8;
    --blocked: #f59e0b;
    --low: #94a3b8;
    --fp: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5;
  }}
  .wrap {{ max-width: 1200px; margin: 0 auto; padding: 28px 20px 60px; }}
  .hero {{
    background: linear-gradient(135deg, #111924 0%, #0f2523 100%);
    border: 1px solid var(--border); border-radius: 16px; padding: 24px 28px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 18px;
  }}
  .hero h1 {{ margin: 0 0 6px; font-size: 1.55rem; letter-spacing: -0.02em; }}
  .hero .sub {{ color: var(--muted); font-size: 0.92rem; }}
  .score-box {{
    text-align: center; background: rgba(0,0,0,0.28); border: 1px solid var(--border);
    border-radius: 14px; padding: 14px 22px; min-width: 165px;
  }}
  .score-val {{ font-size: 2rem; font-weight: 800; color: {badge_color}; line-height: 1.1; }}
  .score-lbl {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin: 18px 0 22px; }}
  .card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px;
  }}
  .card .k {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; }}
  .card .v {{ font-size: 1.5rem; font-weight: 700; margin-top: 4px; }}
  .section {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
    padding: 18px 20px; margin-bottom: 18px;
  }}
  .section h2 {{ margin: 0 0 12px; font-size: 1.05rem; color: var(--gold); }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
  select, input[type="search"] {{
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; font-size: 0.9rem;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }}
  tr:hover td {{ background: rgba(255,255,255,0.02); }}
  a {{ color: #5eead4; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .pill {{
    display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 0.75rem;
    font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em;
  }}
  .pill-high {{ background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.35); }}
  .pill-medium {{ background: rgba(56,189,248,0.16); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.35); }}
  .pill-unverified_blocked {{ background: rgba(245,158,11,0.16); color: #fcd34d; border: 1px solid rgba(245,158,11,0.35); }}
  .pill-low {{ background: rgba(148,163,184,0.16); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.35); }}
  .pill-likely_false_positive {{ background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.35); }}
  .corr-item {{ padding: 8px 12px; border-left: 3px solid var(--accent); background: var(--panel-2); border-radius: 6px; margin-bottom: 8px; }}
  .meta-note {{ color: var(--muted); font-size: 0.8rem; margin-top: 3px; }}
  .footer {{ color: var(--muted); font-size: 0.8rem; text-align: center; margin-top: 26px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>Sherlock Agent — OSINT Footprint Report</h1>
      <div class="sub">Targets: <strong>{title_users}</strong> · Scope: {scope_esc} · Sherlock v{html.escape(report.sherlock_version)}</div>
    </div>
    <div class="score-box">
      <div class="score-val">{report.exposure_score}/100</div>
      <div class="score-lbl">Exposure · {html.escape(report.exposure_level)}</div>
    </div>
  </div>

  <div class="grid" id="kpis"></div>

  <div class="section">
    <h2>Executive Summary</h2>
    <p style="margin:0">{summary_esc}</p>
  </div>

  <div class="section" id="corr-section">
    <h2>Cross-Platform Correlation Signals</h2>
    <div id="corr-list"></div>
  </div>

  <div class="section">
    <h2>Verified Profile Matrix</h2>
    <div class="controls">
      <input type="search" id="q" placeholder="Filter site, handle, title, bio..." style="flex:1; min-width:220px" />
      <select id="f-conf">
        <option value="all">All Confidence Levels</option>
        <option value="high">High Confidence</option>
        <option value="medium">Medium Confidence</option>
        <option value="unverified_blocked">WAF / Login Blocked</option>
        <option value="low">Low Confidence</option>
        <option value="likely_false_positive">Likely False Positives</option>
      </select>
      <select id="f-cat"><option value="all">All Categories</option></select>
    </div>
    <div style="overflow-x:auto">
      <table>
        <thead>
          <tr><th>Confidence</th><th>Handle</th><th>Platform</th><th>Category</th><th>Profile URL &amp; Public Metadata</th></tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
  </div>

  <div class="section">
    <h2>Defensive Recommendations</h2>
    <ul id="recs" style="margin:0; padding-left:20px"></ul>
  </div>

  <div class="footer">
    Generated by <strong>Sherlock Agent</strong> (LangGraph + sherlock-project + Anti-False-Positive Verifier). Matching handles do not prove identical ownership without corroborating metadata.
  </div>
</div>

<script>
const REPORT = {data_json};
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, m => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));

const cc = REPORT.confidence_counts || {{}};
const kpis = [
  ['Raw Sherlock Hits', REPORT.total_raw_hits || 0],
  ['High Confidence', cc.high || 0],
  ['Medium Confidence', cc.medium || 0],
  ['WAF / Login Gated', cc.unverified_blocked || 0],
  ['Filtered False Positives', cc.likely_false_positive || 0],
  ['Correlations Found', (REPORT.correlations || []).length],
];
document.getElementById('kpis').innerHTML = kpis.map(([k, v]) =>
  `<div class="card"><div class="k">${{esc(k)}}</div><div class="v">${{esc(v)}}</div></div>`
).join('');

const corrs = REPORT.correlations || [];
document.getElementById('corr-list').innerHTML = corrs.length
  ? corrs.map(c => `<div class="corr-item"><strong>[${{esc(c.strength.toUpperCase())}}] ${{esc(c.kind)}}</strong>: <code>${{esc(c.value)}}</code> — ${{esc(c.note)}}<div class="meta-note">Platforms: ${{esc((c.sites || []).join(', '))}}</div></div>`).join('')
  : '<div class="meta-note">No cross-platform correlation signals observed.</div>';

const cats = [...new Set((REPORT.verified_profiles || []).map(p => p.category))].sort();
const catSel = document.getElementById('f-cat');
cats.forEach(c => {{ const o = document.createElement('option'); o.value = c; o.textContent = c; catSel.appendChild(o); }});

function renderRows() {{
  const q = document.getElementById('q').value.trim().toLowerCase();
  const fc = document.getElementById('f-conf').value;
  const fcat = document.getElementById('f-cat').value;
  const list = (REPORT.verified_profiles || []).filter(p => {{
    if (fc !== 'all' && p.confidence !== fc) return false;
    if (fcat !== 'all' && p.category !== fcat) return false;
    if (q) {{
      const hay = `${{p.site}} ${{p.username}} ${{p.url_user}} ${{p.page_title}} ${{p.og_title}} ${{p.og_description}}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
  document.getElementById('rows').innerHTML = list.length ? list.map(p => `
    <tr>
      <td><span class="pill pill-${{esc(p.confidence)}}">${{esc(p.confidence.replaceAll('_',' '))}}</span><div class="meta-note">${{Math.round((p.confidence_score||0)*100)}}% · HTTP ${{esc(p.http_status ?? '-')}}</div></td>
      <td><code>${{esc(p.username)}}</code></td>
      <td><strong>${{esc(p.site)}}</strong></td>
      <td>${{esc(p.category)}}</td>
      <td>
        <a href="${{esc(p.url_user)}}" target="_blank" rel="noopener noreferrer">${{esc(p.url_user)}}</a>
        ${{p.og_title || p.page_title ? `<div class="meta-note">Title: ${{esc(p.og_title || p.page_title)}}</div>` : ''}}
        ${{p.og_description ? `<div class="meta-note">Bio: ${{esc(p.og_description)}}</div>` : ''}}
        ${{(p.reasons && p.reasons.length) ? `<div class="meta-note">Check: ${{esc(p.reasons.join(' · '))}}</div>` : ''}}
      </td>
    </tr>
  `).join('') : '<tr><td colspan="5" class="meta-note">No profiles match the active filters.</td></tr>';
}}

document.getElementById('q').addEventListener('input', renderRows);
document.getElementById('f-conf').addEventListener('change', renderRows);
document.getElementById('f-cat').addEventListener('change', renderRows);
renderRows();

document.getElementById('recs').innerHTML = (REPORT.recommendations || []).map(r => `<li>${{esc(r)}}</li>`).join('');
</script>
</body>
</html>
"""


def save_report_bundle(report: AuditReport, output_dir: Path, stem: str | None = None) -> dict[str, str]:
    """Write report.json, report.md, and report.html to output_dir and return paths."""
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = stem or "_".join(report.usernames[:3]) or "audit"

    json_path = output_dir / f"{safe_stem}_report.json"
    md_path = output_dir / f"{safe_stem}_report.md"
    html_path = output_dir / f"{safe_stem}_report.html"

    json_path.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    html_path.write_text(render_html_report(report), encoding="utf-8")
    return {
        "json": str(json_path),
        "markdown": str(md_path),
        "html": str(html_path),
    }
