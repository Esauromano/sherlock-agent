"""Unit and integration tests for Sherlock Agent (runner, verifier, LangGraph, reports, MCP, Web UI)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from sherlock_agent.graph_agent import build_sherlock_graph, run_autonomous_audit
from sherlock_agent.mcp_server import handle_jsonrpc_request
from sherlock_agent.models import ProfileHit
from sherlock_agent.reporter import render_html_report, render_markdown_report, save_report_bundle
from sherlock_agent.runner import list_supported_sites, parse_sherlock_csv, validate_username
from sherlock_agent.verifier import (
    classify_platform_category,
    generate_handle_variants,
    verify_and_correlate,
    verify_single_hit,
)
from sherlock_agent.web import create_app


def test_validate_username_and_variants() -> None:
    assert validate_username("@esauromano") == "esauromano"
    assert validate_username("john.doe_99") == "john.doe_99"
    with pytest.raises(ValueError):
        validate_username("bad user; rm -rf /")

    variants = generate_handle_variants("john_doe", max_variants=5)
    assert "john_doe" in variants
    assert "johndoe" in variants
    assert "john.doe" in variants


def test_list_supported_sites_from_sherlock_catalog() -> None:
    all_sites = list_supported_sites(limit=500)
    assert len(all_sites) >= 300
    git_sites = list_supported_sites(query="github", limit=20)
    assert any(s["site"] == "GitHub" for s in git_sites)


def test_parse_sherlock_csv(tmp_path: Path) -> None:
    csv_file = tmp_path / "esauromano.csv"
    csv_file.write_text(
        "username,name,url_main,url_user,exists,http_status,response_time_s\n"
        "esauromano,GitHub,https://github.com/,https://github.com/esauromano,Claimed,200,0.42\n"
        "esauromano,MissingSite,https://ex.com/,https://ex.com/esauromano,Available,404,0.12\n",
        encoding="utf-8",
    )
    hits = parse_sherlock_csv(csv_file)
    assert len(hits) == 1
    assert hits[0].site == "GitHub"
    assert hits[0].http_status == 200
    assert hits[0].response_time_s == pytest.approx(0.42)


def _mock_response(status: int, url: str, text: str) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status
    resp.url = httpx.URL(url)
    resp.text = text
    return resp


def test_verifier_distinguishes_high_soft404_waf_and_redirects() -> None:
    hit_ok = ProfileHit("esauromano", "GitHub", "https://github.com/esauromano", "https://github.com/", 200, 0.3)
    html_ok = (
        "<html><head><title>esauromano (Esau Romano) · GitHub</title>"
        '<meta property="og:title" content="esauromano - Overview" />'
        '<meta property="og:description" content="Builder of LegalTech and AI Agent Harnesses in Mexico." />'
        "</head><body><script>var captchaEnabled = false;</script>ok</body></html>"
    )
    with patch("sherlock_agent.verifier.httpx.Client") as cls:
        cls.return_value.__enter__.return_value.get.return_value = _mock_response(200, hit_ok.url_user, html_ok)
        v = verify_single_hit(hit_ok, perform_http_check=True)
        assert v.confidence == "high"
        assert v.confidence_score >= 0.85
        assert v.category == "Developer & Tech"

    # Soft-404 disguised as HTTP 200
    hit_fp = ProfileHit("esauromano", "FakeForum", "https://forum.example/u/esauromano", "https://forum.example/", 200, 0.2)
    with patch("sherlock_agent.verifier.httpx.Client") as cls:
        cls.return_value.__enter__.return_value.get.return_value = _mock_response(
            200, hit_fp.url_user, "<html><head><title>User Not Found</title></head><body>Sorry, page not found</body></html>"
        )
        v_fp = verify_single_hit(hit_fp, perform_http_check=True)
        assert v_fp.confidence == "likely_false_positive"

    # WAF / Anti-bot block -> honest unverified_blocked (zero bypass)
    hit_waf = ProfileHit("esauromano", "ProtectedSite", "https://protected.example/esauromano", "https://protected.example/", 403, 0.2)
    with patch("sherlock_agent.verifier.httpx.Client") as cls:
        cls.return_value.__enter__.return_value.get.return_value = _mock_response(
            403, hit_waf.url_user, "<html><body>Attention Required! | Cloudflare</body></html>"
        )
        v_waf = verify_single_hit(hit_waf, perform_http_check=True)
        assert v_waf.confidence == "unverified_blocked"

    # Redirected to homepage root -> false positive
    hit_root = ProfileHit("esauromano", "RedirectedSite", "https://redir.example/u/esauromano", "https://redir.example/", 200, 0.2)
    with patch("sherlock_agent.verifier.httpx.Client") as cls:
        cls.return_value.__enter__.return_value.get.return_value = _mock_response(
            200, "https://redir.example/", "<html><head><title>Welcome Home</title></head></html>"
        )
        v_root = verify_single_hit(hit_root, perform_http_check=True)
        assert v_root.confidence == "likely_false_positive"


def test_langgraph_pipeline_and_reports(tmp_path: Path) -> None:
    fake_hits = [
        ProfileHit("esauromano", "GitHub", "https://github.com/esauromano", "https://github.com/", 200, 0.3),
        ProfileHit("esauromano", "HuggingFace", "https://huggingface.co/esauromano", "https://huggingface.co/", 200, 0.4),
        ProfileHit("esauromano", "Reddit", "https://www.reddit.com/user/esauromano", "https://www.reddit.com/", 200, 0.5),
    ]
    assert build_sherlock_graph() is not None
    with patch("sherlock_agent.graph_agent.run_sherlock_scan", return_value=(fake_hits, [])):
        report = run_autonomous_audit(["esauromano"], sites=["GitHub", "HuggingFace", "Reddit"], verify_http=False)

    assert report.total_raw_hits == 3
    assert report.exposure_score > 0
    assert any(c.kind == "shared_handle" for c in report.correlations)
    assert any(c.kind == "category_cluster" for c in report.correlations)

    md = render_markdown_report(report)
    html_out = render_html_report(report)
    assert "Sherlock OSINT Audit Report" in md
    assert "esauromano" in html_out
    assert "Verified Profile Matrix" in html_out

    saved = save_report_bundle(report, tmp_path)
    for k in ("json", "markdown", "html"):
        assert Path(saved[k]).is_file()


def test_mcp_jsonrpc_protocol_and_tools() -> None:
    init_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "sherlock-agent-mcp"

    list_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert tool_names == {
        "sherlock_scan_username",
        "sherlock_correlate_usernames",
        "sherlock_verify_profiles",
        "sherlock_list_sites",
    }

    sites_resp = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "sherlock_list_sites", "arguments": {"query": "github", "limit": 10}},
        }
    )
    assert sites_resp is not None
    payload = json.loads(sites_resp["result"]["content"][0]["text"])
    assert payload["count"] >= 1
    assert any(s["site"] == "GitHub" for s in payload["sites"])

    verify_resp = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "sherlock_verify_profiles",
                "arguments": {
                    "username": "esauromano",
                    "profiles": [{"site": "GitHub", "url": "https://github.com/esauromano"}],
                    "perform_http_check": False,
                },
            },
        }
    )
    assert verify_resp is not None
    v_payload = json.loads(verify_resp["result"]["content"][0]["text"])
    assert v_payload["verified_profiles"][0]["category"] == "Developer & Tech"


def test_fastapi_web_ui_routes(tmp_path: Path) -> None:
    app = create_app(reports_dir=tmp_path)
    client = TestClient(app)

    assert client.get("/").status_code == 200
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"

    s = client.get("/api/sites?q=github")
    assert s.status_code == 200
    assert s.json()["count"] >= 1

    fake_hits = [ProfileHit("esauromano", "GitHub", "https://github.com/esauromano", "https://github.com/", 200, 0.2)]
    with patch("sherlock_agent.graph_agent.run_sherlock_scan", return_value=(fake_hits, [])):
        r = client.post(
            "/api/audit",
            json={"usernames": ["esauromano"], "sites": ["GitHub"], "verify_http": False, "save_report": True},
        )
    assert r.status_code == 200
    data = r.json()
    assert data["total_raw_hits"] == 1
    assert "saved_files" in data
    assert Path(data["saved_files"]["html"]).is_file()


def test_harness_layer_files_exist() -> None:
    root = Path(__file__).resolve().parent.parent
    assert (root / "AGENTS.md").is_file()
    assert (root / "skills" / "sherlock-osint-audit" / "SKILL.md").is_file()
    assert (root / "launcher_mcp.sh").is_file()
    assert classify_platform_category("GitHub", "https://github.com") == "Developer & Tech"
