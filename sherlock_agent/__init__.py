"""Sherlock Agent — LangGraph OSINT Agent, MCP Server & Anti-False-Positive Verifier."""

from .models import AuditReport, CorrelationSignal, ProfileHit, VerifiedProfile
from .runner import list_supported_sites, run_sherlock_scan
from .verifier import generate_handle_variants, verify_and_correlate

__version__ = "1.0.0"

__all__ = [
    "AuditReport",
    "CorrelationSignal",
    "ProfileHit",
    "VerifiedProfile",
    "__version__",
    "generate_handle_variants",
    "list_supported_sites",
    "run_sherlock_scan",
    "verify_and_correlate",
]
