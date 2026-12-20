"""On-demand FastAPI Web UI & JSON API for Sherlock Agent (never left running when idle)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .graph_agent import run_autonomous_audit
from .reporter import render_html_report, render_markdown_report, save_report_bundle
from .runner import HIGH_SIGNAL_SITES, get_sherlock_version, list_supported_sites


class AuditRequest(BaseModel):
    usernames: list[str] = Field(..., min_length=1)
    sites: list[str] | None = None
    fast_high_signal: bool = True
    include_variants: bool = False
    include_nsfw: bool = False
    verify_http: bool = True
    timeout: int = Field(default=12, ge=3, le=60)
    save_report: bool = False


def create_app(reports_dir: Path | None = None) -> FastAPI:
    app = FastAPI(
        title="Sherlock Agent — OSINT Harness & LangGraph Auditor",
        version=__version__,
    )
    out_dir = (reports_dir or Path.cwd() / "reports").resolve()

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "sherlock_version": get_sherlock_version(),
            "high_signal_count": len(HIGH_SIGNAL_SITES),
        }

    @app.get("/api/sites")
    def api_sites(q: str = "", include_nsfw: bool = False, limit: int = 100) -> dict[str, Any]:
        sites = list_supported_sites(query=q, include_nsfw=include_nsfw, limit=limit)
        return {"count": len(sites), "sites": sites}

    @app.post("/api/audit")
    def api_audit(req: AuditRequest) -> JSONResponse:
        try:
            report = run_autonomous_audit(
                req.usernames,
                sites=req.sites,
                fast_high_signal=req.fast_high_signal,
                include_variants=req.include_variants,
                include_nsfw=req.include_nsfw,
                verify_http=req.verify_http,
                timeout=req.timeout,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        payload = report.to_dict()
        payload["markdown"] = render_markdown_report(report)
        payload["html_report"] = render_html_report(report)
        if req.save_report:
            payload["saved_files"] = save_report_bundle(report, out_dir)
        return JSONResponse(payload)

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Sherlock Agent — OSINT Harness</title>
<style>
  :root { --bg:#0b0f14; --panel:#121821; --panel2:#18212e; --border:#243041; --text:#e6edf3; --muted:#8b9bb4; --accent:#10b981; --gold:#d4b277; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }
  .wrap { max-width:1100px; margin:0 auto; padding:28px 20px 60px; }
  .panel { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px 22px; margin-bottom:18px; }
  h1 { margin:0 0 6px; font-size:1.5rem; }
  .sub { color:var(--muted); font-size:0.9rem; margin-bottom:16px; }
  .row { display:flex; flex-wrap:wrap; gap:12px; align-items:center; margin-bottom:12px; }
  input[type="text"], select { background:var(--panel2); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px 12px; font-size:0.95rem; }
  button { background:var(--accent); color:#042017; border:none; border-radius:8px; padding:10px 18px; font-weight:700; cursor:pointer; font-size:0.95rem; }
  button:disabled { opacity:0.55; cursor:wait; }
  .btn-sec { background:var(--panel2); color:var(--text); border:1px solid var(--border); }
  label { font-size:0.88rem; color:var(--muted); display:flex; align-items:center; gap:6px; }
  iframe { width:100%; min-height:680px; border:1px solid var(--border); border-radius:12px; background:#0b0f14; }
  .status { color:var(--gold); font-size:0.9rem; }
</style>
</head>
<body>
<div class="wrap">
  <div class="panel">
    <h1>Sherlock Agent · Autonomous OSINT Harness</h1>
    <div class="sub">Powered by <strong>sherlock-project</strong> + <strong>LangGraph</strong> + Anti-False-Positive Verifier · Defensive / Authorized Audits Only</div>
    <div class="row">
      <input type="text" id="users" placeholder="Username(s), comma-separated (e.g. esauromano)" style="flex:1; min-width:260px" />
      <select id="mode">
        <option value="fast">High-Signal (25 top platforms · Fast)</option>
        <option value="full">Full Catalog (400+ platforms · Deep)</option>
      </select>
      <button id="runBtn" onclick="runAudit()">Run LangGraph Audit</button>
    </div>
    <div class="row">
      <label><input type="checkbox" id="verify" checked /> Anti-false-positive HTTP verification</label>
      <label><input type="checkbox" id="variants" /> Include handle variants</label>
      <label><input type="checkbox" id="save" /> Save HTML/MD/JSON to ./reports/</label>
      <button class="btn-sec" id="dlBtn" style="display:none" onclick="downloadHtml()">Download HTML Report</button>
      <span class="status" id="status"></span>
    </div>
  </div>
  <div id="out" style="display:none">
    <iframe id="frame"></iframe>
  </div>
</div>
<script>
let LAST_HTML = '';
let LAST_USERS = 'audit';
async function runAudit() {
  const raw = document.getElementById('users').value.trim();
  if (!raw) return;
  const usernames = raw.split(',').map(s => s.trim()).filter(Boolean);
  LAST_USERS = usernames.join('_');
  const btn = document.getElementById('runBtn');
  const st = document.getElementById('status');
  btn.disabled = true;
  st.textContent = 'Running LangGraph pipeline (Sherlock + verification + correlation)...';
  try {
    const resp = await fetch('/api/audit', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        usernames,
        fast_high_signal: document.getElementById('mode').value === 'fast',
        verify_http: document.getElementById('verify').checked,
        include_variants: document.getElementById('variants').checked,
        save_report: document.getElementById('save').checked,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || 'Audit failed');
    LAST_HTML = data.html_report || '';
    document.getElementById('out').style.display = 'block';
    document.getElementById('frame').srcdoc = LAST_HTML;
    document.getElementById('dlBtn').style.display = 'inline-block';
    st.textContent = `Done in ${data.elapsed_seconds}s — Score: ${data.exposure_score}/100 (${data.exposure_level})`;
  } catch (e) {
    st.textContent = 'Error: ' + e.message;
  } finally {
    btn.disabled = false;
  }
}
function downloadHtml() {
  const blob = new Blob([LAST_HTML], {type: 'text/html;charset=utf-8'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `${LAST_USERS}_sherlock_report.html`;
  a.click();
}
</script>
</body>
</html>"""

    return app
