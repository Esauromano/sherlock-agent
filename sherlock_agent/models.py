"""Structured data models for Sherlock Agent OSINT audits."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ProfileHit:
    username: str
    site: str
    url_user: str
    url_main: str = ""
    http_status: int | None = None
    response_time_s: float | None = None
    exists_raw: str = "Claimed"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerifiedProfile:
    username: str
    site: str
    url_user: str
    url_main: str
    category: str
    confidence: str  # "high" | "medium" | "low" | "likely_false_positive" | "unverified_blocked"
    confidence_score: float  # 0.0 - 1.0
    http_status: int | None
    response_time_s: float | None
    page_title: str = ""
    og_title: str = ""
    og_description: str = ""
    final_url: str = ""
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["reasons"] = list(self.reasons)
        return d


@dataclass(frozen=True)
class CorrelationSignal:
    kind: str  # "shared_handle" | "shared_token" | "shared_domain" | "category_cluster"
    value: str
    sites: tuple[str, ...]
    strength: str  # "strong" | "moderate" | "weak"
    note: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["sites"] = list(self.sites)
        return d


@dataclass
class AuditReport:
    usernames: list[str]
    generated_at: str
    sherlock_version: str
    sites_scope: str
    total_raw_hits: int
    verified_profiles: list[VerifiedProfile] = field(default_factory=list)
    correlations: list[CorrelationSignal] = field(default_factory=list)
    category_counts: dict[str, int] = field(default_factory=dict)
    confidence_counts: dict[str, int] = field(default_factory=dict)
    exposure_score: int = 0  # 0-100
    exposure_level: str = "Low"  # "Low" | "Moderate" | "Elevated" | "High"
    executive_summary: str = ""
    recommendations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "usernames": self.usernames,
            "generated_at": self.generated_at,
            "sherlock_version": self.sherlock_version,
            "sites_scope": self.sites_scope,
            "total_raw_hits": self.total_raw_hits,
            "verified_profiles": [p.to_dict() for p in self.verified_profiles],
            "correlations": [c.to_dict() for c in self.correlations],
            "category_counts": self.category_counts,
            "confidence_counts": self.confidence_counts,
            "exposure_score": self.exposure_score,
            "exposure_level": self.exposure_level,
            "executive_summary": self.executive_summary,
            "recommendations": self.recommendations,
            "warnings": self.warnings,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
        }
