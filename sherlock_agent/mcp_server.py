"""Zero-dependency stdio MCP Server (JSON-RPC 2.0) for Sherlock Agent.

Connects Antigravity (CLI & Desktop), Claude Desktop/Code, OpenAI Codex CLI,
Hermes, Cursor, Windsurf, DeepSeek, and any MCP-compatible Agent Harness.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .graph_agent import run_autonomous_audit
from .models import ProfileHit
from .reporter import render_markdown_report, save_report_bundle
from .runner import HIGH_SIGNAL_SITES, list_supported_sites
from .verifier import verify_and_correlate

SERVER_NAME = "sherlock-agent-mcp"
SUPPORTED_PROTOCOL_VERSION = "2025-03-26"

SERVER_INSTRUCTIONS = (
    "Sherlock Agent MCP Server (Defensive OSINT Username Audit & Correlation Harness powered by "
    "sherlock-project + LangGraph). Use strictly for authorized / defensive digital-footprint audits. "
    "Workflow: 1) Use `sherlock_scan_username` (with `fast_high_signal=true` for rapid checks or "
    "`sites` for targeted platforms) or `sherlock_correlate_usernames` for full multi-handle LangGraph "
    "correlation + exposure scoring; 2) Always separate High/Medium verified hits from `unverified_blocked` "
    "(WAF/login walls) and `likely_false_positive`; 3) Optionally emit an interactive standalone HTML "
    "report with `save_reports_dir`."
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "sherlock_scan_username",
        "description": (
            "Scan a username across public platforms using sherlock-project with anti-false-positive "
            "HTTP verification, platform categorization, and exposure scoring."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "Target username/handle (e.g. 'esauromano')."},
                "sites": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of specific platform names (e.g. ['GitHub','GitLab','Reddit']).",
                },
                "fast_high_signal": {
                    "type": "boolean",
                    "default": True,
                    "description": "When true and `sites` is omitted, scans the 25 highest-signal platforms rapidly instead of all 400+.",
                },
                "verify_http": {
                    "type": "boolean",
                    "default": True,
                    "description": "Run live anti-false-positive verification (detects soft-404s, login walls, WAF blocks & public titles).",
                },
                "include_nsfw": {"type": "boolean", "default": False},
                "timeout": {"type": "integer", "default": 12, "minimum": 3, "maximum": 60},
                "save_reports_dir": {
                    "type": "string",
                    "description": "Optional directory path to save interactive HTML, Markdown, and JSON reports.",
                },
            },
            "required": ["username"],
        },
    },
    {
        "name": "sherlock_correlate_usernames",
        "description": (
            "Run the full 5-stage autonomous LangGraph OSINT workflow across one or more usernames "
            "(with optional defensive handle variants) to correlate cross-platform presence and score exposure."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "usernames": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "One or more usernames to audit and correlate.",
                },
                "sites": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional subset of sites.",
                },
                "fast_high_signal": {"type": "boolean", "default": True},
                "include_variants": {
                    "type": "boolean",
                    "default": False,
                    "description": "Generate defensive handle permutations (e.g. '_', '.', '-') automatically.",
                },
                "verify_http": {"type": "boolean", "default": True},
                "include_nsfw": {"type": "boolean", "default": False},
                "timeout": {"type": "integer", "default": 12},
                "save_reports_dir": {"type": "string", "description": "Optional folder to write HTML/MD/JSON reports."},
            },
            "required": ["usernames"],
        },
    },
    {
        "name": "sherlock_verify_profiles",
        "description": (
            "Independently verify a list of candidate profile URLs for soft-404s, login redirects, "
            "WAF blocks, and cross-platform metadata correlation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "Expected username/handle."},
                "profiles": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "site": {"type": "string"},
                            "url": {"type": "string"},
                        },
                        "required": ["site", "url"],
                    },
                    "minItems": 1,
                },
                "perform_http_check": {"type": "boolean", "default": True},
            },
            "required": ["username", "profiles"],
        },
    },
    {
        "name": "sherlock_list_sites",
        "description": "Search or list the 400+ platforms supported by the installed sherlock-project catalog.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "default": "", "description": "Optional substring filter (e.g. 'git', 'dev', 'music')."},
                "include_nsfw": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "default": 50, "minimum": 1, "maximum": 500},
            },
        },
    },
]


def handle_tool_call(name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
    args = arguments or {}
    if name == "sherlock_scan_username":
        username = str(args.get("username") or "").strip()
        report = run_autonomous_audit(
            [username],
            sites=args.get("sites"),
            fast_high_signal=bool(args.get("fast_high_signal", True)),
            include_variants=False,
            include_nsfw=bool(args.get("include_nsfw", False)),
            verify_http=bool(args.get("verify_http", True)),
            timeout=int(args.get("timeout", 12)),
        )
        payload = report.to_dict()
        if args.get("save_reports_dir"):
            payload["saved_files"] = save_report_bundle(report, Path(str(args["save_reports_dir"])))
        payload["markdown_summary"] = render_markdown_report(report)
        return payload

    if name == "sherlock_correlate_usernames":
        usernames = [str(u) for u in (args.get("usernames") or [])]
        report = run_autonomous_audit(
            usernames,
            sites=args.get("sites"),
            fast_high_signal=bool(args.get("fast_high_signal", True)),
            include_variants=bool(args.get("include_variants", False)),
            include_nsfw=bool(args.get("include_nsfw", False)),
            verify_http=bool(args.get("verify_http", True)),
            timeout=int(args.get("timeout", 12)),
        )
        payload = report.to_dict()
        if args.get("save_reports_dir"):
            payload["saved_files"] = save_report_bundle(report, Path(str(args["save_reports_dir"])))
        return payload

    if name == "sherlock_verify_profiles":
        username = str(args.get("username") or "").strip()
        raw_profiles = args.get("profiles") or []
        hits = [
            ProfileHit(username=username, site=str(p["site"]), url_user=str(p["url"]))
            for p in raw_profiles
        ]
        verified, corrs, cats, confs, score, level = verify_and_correlate(
            hits,
            perform_http_check=bool(args.get("perform_http_check", True)),
        )
        return {
            "username": username,
            "verified_profiles": [p.to_dict() for p in verified],
            "correlations": [c.to_dict() for c in corrs],
            "category_counts": cats,
            "confidence_counts": confs,
            "exposure_score": score,
            "exposure_level": level,
        }

    if name == "sherlock_list_sites":
        sites = list_supported_sites(
            query=str(args.get("query") or ""),
            include_nsfw=bool(args.get("include_nsfw", False)),
            limit=int(args.get("limit", 50)),
        )
        return {
            "count": len(sites),
            "high_signal_preset": list(HIGH_SIGNAL_SITES),
            "sites": sites,
        }

    raise ValueError(f"Unknown MCP tool: {name}")


def handle_jsonrpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    # Notifications have no id
    if method == "notifications/initialized" or req_id is None and method and method.startswith("notifications/"):
        return None

    try:
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                    "instructions": SERVER_INSTRUCTIONS,
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            data = handle_tool_call(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, ensure_ascii=False)}],
                "isError": True,
            },
        }


def main() -> None:
    """Run stdio newline-delimited JSON-RPC 2.0 MCP server."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_jsonrpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
