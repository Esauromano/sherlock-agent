"""Autonomous 5-stage LangGraph OSINT workflow for Sherlock Agent."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Sequence, TypedDict

from langgraph.graph import END, START, StateGraph

from .models import AuditReport, CorrelationSignal, ProfileHit, VerifiedProfile
from .runner import HIGH_SIGNAL_SITES, get_sherlock_version, run_sherlock_scan, validate_username
from .verifier import generate_handle_variants, verify_and_correlate


class SherlockGraphState(TypedDict, total=False):
    # Inputs
    usernames: list[str]
    sites: list[str] | None
    include_variants: bool
    include_nsfw: bool
    verify_http: bool
    timeout: int
    proxy: str | None
    # Internal state
    started_at: float
    planned_usernames: list[str]
    sites_scope: str
    raw_hits: list[ProfileHit]
    warnings: list[str]
    verified_profiles: list[VerifiedProfile]
    correlations: list[CorrelationSignal]
    category_counts: dict[str, int]
    confidence_counts: dict[str, int]
    exposure_score: int
    exposure_level: str
    report: AuditReport


def _plan_investigation(state: SherlockGraphState) -> dict[str, Any]:
    raw_users = state.get("usernames") or []
    clean = [validate_username(u) for u in raw_users]
    planned: list[str] = []
    seen: set[str] = set()
    for u in clean:
        for candidate in (generate_handle_variants(u, max_variants=3) if state.get("include_variants") else [u]):
            if candidate.lower() not in seen:
                seen.add(candidate.lower())
                planned.append(candidate)

    sites = state.get("sites")
    if sites:
        scope = f"Targeted ({len(sites)} platforms)"
    else:
        scope = "Full Sherlock catalog (400+ platforms)"

    return {
        "started_at": time.time(),
        "planned_usernames": planned,
        "sites_scope": scope,
        "warnings": [],
    }


def _run_sherlock_node(state: SherlockGraphState) -> dict[str, Any]:
    hits, warnings = run_sherlock_scan(
        state["planned_usernames"],
        sites=state.get("sites"),
        timeout=int(state.get("timeout") or 12),
        include_nsfw=bool(state.get("include_nsfw", False)),
        proxy=state.get("proxy"),
    )
    return {
        "raw_hits": hits,
        "warnings": list(state.get("warnings") or []) + warnings,
    }


def _verify_and_correlate_node(state: SherlockGraphState) -> dict[str, Any]:
    verified, correlations, cat_counts, conf_counts, score, level = verify_and_correlate(
        state.get("raw_hits") or [],
        perform_http_check=bool(state.get("verify_http", True)),
    )
    return {
        "verified_profiles": verified,
        "correlations": correlations,
        "category_counts": cat_counts,
        "confidence_counts": conf_counts,
        "exposure_score": score,
        "exposure_level": level,
    }


def _risk_and_report_node(state: SherlockGraphState) -> dict[str, Any]:
    profiles = state.get("verified_profiles") or []
    correlations = state.get("correlations") or []
    conf_counts = state.get("confidence_counts") or {}
    cat_counts = state.get("category_counts") or {}
    score = int(state.get("exposure_score") or 0)
    level = str(state.get("exposure_level") or "Low")
    planned = state.get("planned_usernames") or []

    high_n = conf_counts.get("high", 0)
    med_n = conf_counts.get("medium", 0)
    blocked_n = conf_counts.get("unverified_blocked", 0)
    fp_n = conf_counts.get("likely_false_positive", 0)

    summary = (
        f"Audited {len(planned)} handle(s) ({', '.join(planned)}) across {state.get('sites_scope')}. "
        f"Sherlock returned {len(state.get('raw_hits') or [])} raw claim(s): "
        f"{high_n} High confidence, {med_n} Medium confidence, {blocked_n} WAF/login-gated (manual check), "
        f"and {fp_n} filtered as likely false positives. "
        f"Overall Digital Footprint Exposure Score: {score}/100 ({level})."
    )

    recommendations: list[str] = []
    if high_n + med_n >= 4:
        recommendations.append(
            "Consider compartmentalizing handles across developer, personal, and social accounts to reduce cross-platform linkability."
        )
    if any(c.kind == "shared_token" for c in correlations):
        recommendations.append(
            "Public bio/title metadata shares recurring terms across multiple platforms; review whether that overlap is intentional."
        )
    if blocked_n > 0:
        recommendations.append(
            f"{blocked_n} platform(s) gated automated verification (WAF/login wall); confirm them manually in a browser before drawing conclusions."
        )
    if fp_n > 0:
        recommendations.append(
            f"Excluded {fp_n} likely false-positive hit(s) (HTTP 404/soft-404/homepage redirect) from active exposure scoring."
        )
    if not recommendations:
        recommendations.append(
            "Low observed public handle overlap across the scanned catalog; re-run with full catalog or defensive handle variants if deeper coverage is needed."
        )

    elapsed = max(0.0, time.time() - float(state.get("started_at") or time.time()))
    report = AuditReport(
        usernames=planned,
        generated_at=datetime.now(timezone.utc).isoformat(),
        sherlock_version=get_sherlock_version(),
        sites_scope=str(state.get("sites_scope") or ""),
        total_raw_hits=len(state.get("raw_hits") or []),
        verified_profiles=profiles,
        correlations=correlations,
        category_counts=cat_counts,
        confidence_counts=conf_counts,
        exposure_score=score,
        exposure_level=level,
        executive_summary=summary,
        recommendations=recommendations,
        warnings=list(state.get("warnings") or []),
        elapsed_seconds=elapsed,
    )
    return {"report": report}


def build_sherlock_graph() -> Any:
    """Compile the autonomous LangGraph StateGraph for Sherlock OSINT audits."""
    graph = StateGraph(SherlockGraphState)
    graph.add_node("plan_investigation", _plan_investigation)
    graph.add_node("run_sherlock_scan", _run_sherlock_node)
    graph.add_node("verify_and_correlate", _verify_and_correlate_node)
    graph.add_node("generate_report", _risk_and_report_node)

    graph.add_edge(START, "plan_investigation")
    graph.add_edge("plan_investigation", "run_sherlock_scan")
    graph.add_edge("run_sherlock_scan", "verify_and_correlate")
    graph.add_edge("verify_and_correlate", "generate_report")
    graph.add_edge("generate_report", END)
    return graph.compile()


def run_autonomous_audit(
    usernames: Sequence[str],
    *,
    sites: Sequence[str] | None = None,
    fast_high_signal: bool = False,
    include_variants: bool = False,
    include_nsfw: bool = False,
    verify_http: bool = True,
    timeout: int = 12,
    proxy: str | None = None,
) -> AuditReport:
    """Execute the full LangGraph autonomous OSINT workflow and return an AuditReport."""
    target_sites = list(sites) if sites else (list(HIGH_SIGNAL_SITES) if fast_high_signal else None)
    app = build_sherlock_graph()
    result = app.invoke(
        {
            "usernames": list(usernames),
            "sites": target_sites,
            "include_variants": include_variants,
            "include_nsfw": include_nsfw,
            "verify_http": verify_http,
            "timeout": timeout,
            "proxy": proxy,
        }
    )
    return result["report"]
