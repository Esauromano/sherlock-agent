"""Unified CLI for Sherlock Agent (`scan`, `correlate`, `sites`, `web`, `mcp`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .graph_agent import run_autonomous_audit
from .mcp_server import main as run_mcp_main
from .reporter import render_markdown_report, save_report_bundle
from .runner import list_supported_sites


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sherlock-agent",
        description="Sherlock Agent — LangGraph OSINT Agent, Anti-False-Positive Verifier, MCP Server & Web UI.",
    )
    parser.add_argument("--version", action="version", version=f"sherlock-agent {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name, help_txt in (
        ("scan", "Run an audited OSINT scan on one or more usernames"),
        ("correlate", "Run multi-handle LangGraph correlation & exposure scoring"),
    ):
        p = sub.add_parser(cmd_name, help=help_txt)
        p.add_argument("usernames", nargs="+", help="Username(s) to audit")
        p.add_argument("--site", action="append", dest="sites", help="Specific platform(s) to scan (repeatable)")
        p.add_argument("--full", action="store_true", help="Scan full 400+ Sherlock catalog instead of 25 high-signal platforms")
        p.add_argument("--variants", action="store_true", help="Include defensive handle variants")
        p.add_argument("--no-verify", action="store_true", help="Skip live anti-false-positive HTTP verification")
        p.add_argument("--nsfw", action="store_true", help="Include NSFW sites")
        p.add_argument("--timeout", type=int, default=12, help="Per-request timeout in seconds (default: 12)")
        p.add_argument("--proxy", type=str, default=None, help="Optional SOCKS/HTTP proxy URL")
        p.add_argument("--out-dir", type=Path, default=None, help="Save JSON, Markdown, and interactive HTML reports")
        p.add_argument("--json", action="store_true", dest="as_json", help="Print structured JSON to stdout")

    p_sites = sub.add_parser("sites", help="List/search supported sherlock-project platforms")
    p_sites.add_argument("--search", default="", help="Substring filter")
    p_sites.add_argument("--nsfw", action="store_true", help="Include NSFW sites")
    p_sites.add_argument("--limit", type=int, default=50)

    p_web = sub.add_parser("web", help="Launch on-demand local FastAPI Web UI (Ctrl+C to stop)")
    p_web.add_argument("--host", default="127.0.0.1")
    p_web.add_argument("--port", type=int, default=8765)

    sub.add_parser("mcp", help="Run stdio JSON-RPC 2.0 MCP server for AI agents/harnesses")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        run_mcp_main()
        return 0

    if args.command == "web":
        import uvicorn
        from .web import create_app

        uvicorn.run(create_app(), host=args.host, port=args.port)
        return 0

    if args.command == "sites":
        items = list_supported_sites(query=args.search, include_nsfw=args.nsfw, limit=args.limit)
        print(json.dumps({"count": len(items), "sites": items}, ensure_ascii=False, indent=2))
        return 0

    report = run_autonomous_audit(
        args.usernames,
        sites=args.sites,
        fast_high_signal=(not args.full and not args.sites),
        include_variants=bool(args.variants),
        include_nsfw=bool(args.nsfw),
        verify_http=(not args.no_verify),
        timeout=args.timeout,
        proxy=args.proxy,
    )

    saved = None
    if args.out_dir:
        saved = save_report_bundle(report, args.out_dir)

    if args.as_json:
        out = report.to_dict()
        if saved:
            out["saved_files"] = saved
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(render_markdown_report(report))
        if saved:
            print("Saved reports:", json.dumps(saved, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
