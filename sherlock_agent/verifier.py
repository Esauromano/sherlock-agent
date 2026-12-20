"""Anti-false-positive HTTP verifier, platform categorizer, and cross-platform correlator."""

from __future__ import annotations

import html
import re
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Sequence
from urllib.parse import urlparse

import httpx

from .models import CorrelationSignal, ProfileHit, VerifiedProfile

_USER_AGENT = "SherlockAgent-Verifier/1.0 (Defensive OSINT Audit; +https://github.com/Esauromano/sherlock-agent)"

_SOFT_404_PATTERNS = (
    "page not found",
    "404 not found",
    "user not found",
    "profile not found",
    "account suspended",
    "doesn't exist",
    "does not exist",
    "nobody on reddit goes by that name",
    "this account doesn't exist",
    "sorry, this page isn't available",
    "esta página no está disponible",
    "usuario no encontrado",
    "página no encontrada",
    "no se encontró",
    "domain is for sale",
    "buy this domain",
)

_LOGIN_WALL_MARKERS = (
    "/login",
    "/signin",
    "/sign-in",
    "/auth",
    "accounts/login",
    "checkpoint",
)

_WAF_MARKERS = (
    "cf-browser-verification",
    "attention required! | cloudflare",
    "_incapsula_resource",
    "please verify you are a human",
    "verify you are human",
    "just a moment...",
    "datadome",
)

_CATEGORY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Developer & Tech",
        (
            "github", "gitlab", "bitbucket", "stackoverflow", "pypi", "npm", "docker",
            "huggingface", "kaggle", "codepen", "replit", "hackernews", "dev.to",
            "leetcode", "hackerrank", "keybase", "sourceforge", "launchpad", "rubygems",
            "crates", "gitea", "codeberg", "orcid", "npmjs",
        ),
    ),
    (
        "Social & Microblogging",
        (
            "twitter", "x.com", "instagram", "facebook", "threads", "bluesky", "mastodon",
            "tiktok", "snapchat", "telegram", "vk", "weibo", "tumblr", "pinterest",
            "linktree", "about.me", "gravatar", "disqus",
        ),
    ),
    (
        "Media & Creative",
        (
            "youtube", "vimeo", "twitch", "spotify", "soundcloud", "bandcamp", "flickr",
            "behance", "dribbble", "deviantart", "artstation", "unsplash", "500px",
            "medium", "substack", "wattpad", "goodreads", "letterboxd", "last.fm",
        ),
    ),
    (
        "Gaming",
        (
            "steam", "xbox", "playstation", "chess.com", "lichess", "roblox", "minecraft",
            "osu", "speedrun", "itch.io", "epicgames", "kongregate", "myanimelist",
        ),
    ),
    (
        "Business & Professional",
        (
            "linkedin", "angel", "crunchbase", "producthunt", "freelancer", "fiverr",
            "upwork", "slideshare", "speakerdeck", "patreon", "buymeacoffee", "ko-fi",
            "gumroad", "etsy", "ebay",
        ),
    ),
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_OG_TITLE_RE = re.compile(
    r'<meta[^>]+(?:property|name)=["\']og:title["\'][^>]+content=["\'](.*?)["\']',
    re.IGNORECASE | re.DOTALL,
)
_OG_DESC_RE = re.compile(
    r'<meta[^>]+(?:property|name)=["\'](?:og:description|description)["\'][^>]+content=["\'](.*?)["\']',
    re.IGNORECASE | re.DOTALL,
)

_STOP_TOKENS = frozenset(
    {
        "the", "and", "for", "with", "from", "this", "that", "your", "have", "about",
        "profile", "user", "official", "page", "home", "welcome", "posts", "followers",
        "following", "videos", "photos", "music", "code", "repositories", "github",
        "gitlab", "reddit", "youtube", "instagram", "medium", "twitter", "linkedin",
        "para", "con", "por", "los", "las", "una", "del", "perfil", "cuenta", "oficial",
    }
)


def classify_platform_category(site: str, url: str = "") -> str:
    hay = f"{site} {url}".lower()
    for category, keywords in _CATEGORY_RULES:
        if any(k in hay for k in keywords):
            return category
    return "Community & Other"


def generate_handle_variants(username: str, max_variants: int = 6) -> list[str]:
    """Generate common defensive handle permutations for brand/self-audit coverage."""
    base = re.sub(r"[^A-Za-z0-9._\-]", "", (username or "").strip().lstrip("@"))
    if not base:
        return []
    candidates: list[str] = [base]
    lower = base.lower()
    if lower != base:
        candidates.append(lower)

    if "_" in base:
        candidates.append(base.replace("_", ""))
        candidates.append(base.replace("_", "."))
        candidates.append(base.replace("_", "-"))
    elif "." in base:
        candidates.append(base.replace(".", ""))
        candidates.append(base.replace(".", "_"))
    elif "-" in base:
        candidates.append(base.replace("-", ""))
        candidates.append(base.replace("-", "_"))
    else:
        candidates.extend([f"{base}_", f"{base}.dev", f"the{base}"])

    dedup: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        k = c.lower()
        if k not in seen and 1 <= len(c) <= 64:
            seen.add(k)
            dedup.append(c)
        if len(dedup) >= max_variants:
            break
    return dedup


def _clean_html_snippet(raw: str, max_len: int = 180) -> str:
    txt = html.unescape(re.sub(r"\s+", " ", raw or "")).strip()
    return txt[:max_len]


def _extract_public_metadata(body: str) -> tuple[str, str, str]:
    head = body[:40000]
    m_t = _TITLE_RE.search(head)
    m_ot = _OG_TITLE_RE.search(head)
    m_od = _OG_DESC_RE.search(head)
    return (
        _clean_html_snippet(m_t.group(1) if m_t else ""),
        _clean_html_snippet(m_ot.group(1) if m_ot else ""),
        _clean_html_snippet(m_od.group(1) if m_od else "", max_len=240),
    )


def verify_single_hit(
    hit: ProfileHit,
    *,
    perform_http_check: bool = True,
    timeout: float = 8.0,
) -> VerifiedProfile:
    """Verify a single Sherlock hit without bypassing WAFs/CAPTCHAs or login walls."""
    category = classify_platform_category(hit.site, hit.url_user)
    if not perform_http_check:
        score = 0.72 if hit.http_status == 200 else 0.55
        conf = "medium" if hit.http_status == 200 else "low"
        return VerifiedProfile(
            username=hit.username,
            site=hit.site,
            url_user=hit.url_user,
            url_main=hit.url_main,
            category=category,
            confidence=conf,
            confidence_score=score,
            http_status=hit.http_status,
            response_time_s=hit.response_time_s,
            final_url=hit.url_user,
            reasons=("Sherlock reported Claimed (live HTTP re-check skipped).",),
        )

    reasons: list[str] = []
    try:
        with httpx.Client(
            follow_redirects=True,
            timeout=timeout,
            headers={"User-Agent": _USER_AGENT, "Accept-Language": "en-US,en;q=0.8,es;q=0.7"},
        ) as client:
            resp = client.get(hit.url_user)
    except httpx.HTTPError as exc:
        return VerifiedProfile(
            username=hit.username,
            site=hit.site,
            url_user=hit.url_user,
            url_main=hit.url_main,
            category=category,
            confidence="low",
            confidence_score=0.35,
            http_status=hit.http_status,
            response_time_s=hit.response_time_s,
            final_url=hit.url_user,
            reasons=(f"HTTP verification failed ({type(exc).__name__}); keeping Sherlock raw hit as low confidence.",),
        )

    status = resp.status_code
    final_url = str(resp.url)
    body = resp.text[:60000] if resp.text else ""
    low_body = body.lower()
    low_final = final_url.lower()
    low_user = hit.username.lower()

    title, og_title, og_desc = _extract_public_metadata(body)

    # 1. Explicit 404 / 410 => False positive
    if status in (404, 410):
        return VerifiedProfile(
            username=hit.username,
            site=hit.site,
            url_user=hit.url_user,
            url_main=hit.url_main,
            category=category,
            confidence="likely_false_positive",
            confidence_score=0.05,
            http_status=status,
            response_time_s=hit.response_time_s,
            page_title=title,
            og_title=og_title,
            og_description=og_desc,
            final_url=final_url,
            reasons=(f"Direct re-check returned HTTP {status} (not found).",),
        )

    # 2. Anti-bot / WAF / rate-limit block => Report honestly without bypassing
    has_profile_title = bool(low_user and (low_user in title.lower() or low_user in og_title.lower()))
    is_waf_challenge = (
        status in (401, 403, 429)
        or (not has_profile_title and any(w in low_body for w in _WAF_MARKERS))
    )
    if is_waf_challenge:
        return VerifiedProfile(
            username=hit.username,
            site=hit.site,
            url_user=hit.url_user,
            url_main=hit.url_main,
            category=category,
            confidence="unverified_blocked",
            confidence_score=0.50,
            http_status=status,
            response_time_s=hit.response_time_s,
            page_title=title,
            og_title=og_title,
            og_description=og_desc,
            final_url=final_url,
            reasons=(f"Platform gated automated re-check (HTTP {status} / WAF / anti-bot); verify manually in browser.",),
        )

    # 3. Redirected to login wall or root homepage
    parsed_orig = urlparse(hit.url_user)
    parsed_final = urlparse(final_url)
    if any(m in low_final for m in _LOGIN_WALL_MARKERS):
        return VerifiedProfile(
            username=hit.username,
            site=hit.site,
            url_user=hit.url_user,
            url_main=hit.url_main,
            category=category,
            confidence="unverified_blocked",
            confidence_score=0.45,
            http_status=status,
            response_time_s=hit.response_time_s,
            page_title=title,
            og_title=og_title,
            og_description=og_desc,
            final_url=final_url,
            reasons=("Redirected to login/authentication wall; public metadata unavailable.",),
        )

    # 4. Soft-404 text inside 200 OK body/title
    title_and_head = f"{title} {og_title} {low_body[:4000]}".lower()
    matched_soft = next((pat for pat in _SOFT_404_PATTERNS if pat in title_and_head), None)
    if matched_soft:
        return VerifiedProfile(
            username=hit.username,
            site=hit.site,
            url_user=hit.url_user,
            url_main=hit.url_main,
            category=category,
            confidence="likely_false_positive",
            confidence_score=0.12,
            http_status=status,
            response_time_s=hit.response_time_s,
            page_title=title,
            og_title=og_title,
            og_description=og_desc,
            final_url=final_url,
            reasons=(f"Soft-404 marker detected in HTTP {status} response: '{matched_soft}'.",),
        )

    # 5. Redirected to homepage root (dropped username path completely)
    if parsed_orig.path.strip("/") and not parsed_final.path.strip("/"):
        return VerifiedProfile(
            username=hit.username,
            site=hit.site,
            url_user=hit.url_user,
            url_main=hit.url_main,
            category=category,
            confidence="likely_false_positive",
            confidence_score=0.15,
            http_status=status,
            response_time_s=hit.response_time_s,
            page_title=title,
            og_title=og_title,
            og_description=og_desc,
            final_url=final_url,
            reasons=("Profile URL redirected back to site homepage root.",),
        )

    # 6. Positive evidence scoring
    score = 0.55
    if status == 200:
        score += 0.15
        reasons.append("HTTP 200 OK on direct profile URL.")
    if low_user in low_final:
        score += 0.10
        reasons.append("Canonical final URL retains target handle.")
    if low_user in title.lower() or low_user in og_title.lower():
        score += 0.15
        reasons.append("Public page/OpenGraph title explicitly mentions handle.")
    if og_desc and len(og_desc) >= 20:
        score += 0.05
        reasons.append("Public OpenGraph description/bio metadata present.")

    score = min(1.0, round(score, 2))
    if score >= 0.85:
        confidence = "high"
    elif score >= 0.65:
        confidence = "medium"
    else:
        confidence = "low"

    return VerifiedProfile(
        username=hit.username,
        site=hit.site,
        url_user=hit.url_user,
        url_main=hit.url_main,
        category=category,
        confidence=confidence,
        confidence_score=score,
        http_status=status,
        response_time_s=hit.response_time_s,
        page_title=title,
        og_title=og_title,
        og_description=og_desc,
        final_url=final_url,
        reasons=tuple(reasons) or ("Public HTTP response validated.",),
    )


def _extract_identity_tokens(text: str, usernames: set[str]) -> set[str]:
    tokens = set(re.findall(r"[A-Za-zÁÉÍÓÚÑáéíóúñ]{4,}", (text or "").lower()))
    return {t for t in tokens if t not in _STOP_TOKENS and t not in usernames}


def correlate_profiles(profiles: Sequence[VerifiedProfile]) -> list[CorrelationSignal]:
    """Identify cross-platform correlation signals across verified (non-false-positive) profiles."""
    active = [p for p in profiles if p.confidence in ("high", "medium", "unverified_blocked")]
    signals: list[CorrelationSignal] = []

    # 1. Exact handle reuse across platforms
    by_user: dict[str, list[str]] = defaultdict(list)
    for p in active:
        by_user[p.username.lower()].append(p.site)
    for user, sites in by_user.items():
        uniq_sites = tuple(sorted(set(sites)))
        if len(uniq_sites) >= 2:
            strength = "strong" if len(uniq_sites) >= 4 else "moderate"
            signals.append(
                CorrelationSignal(
                    kind="shared_handle",
                    value=user,
                    sites=uniq_sites,
                    strength=strength,
                    note=f"Identical handle '{user}' observed across {len(uniq_sites)} platforms.",
                )
            )

    # 2. Shared public bio/title tokens across >= 2 platforms (strongest identity corroboration)
    usernames_lower = {p.username.lower() for p in active}
    token_sites: dict[str, set[str]] = defaultdict(set)
    for p in active:
        if p.confidence not in ("high", "medium"):
            continue
        blob = f"{p.page_title} {p.og_title} {p.og_description}"
        for tok in _extract_identity_tokens(blob, usernames_lower):
            token_sites[tok].add(p.site)

    shared_tokens = [
        (tok, tuple(sorted(sites)))
        for tok, sites in token_sites.items()
        if len(sites) >= 2
    ]
    shared_tokens.sort(key=lambda item: (-len(item[1]), item[0]))
    for tok, sites in shared_tokens[:8]:
        signals.append(
            CorrelationSignal(
                kind="shared_token",
                value=tok,
                sites=sites,
                strength="strong" if len(sites) >= 3 else "moderate",
                note=f"Public metadata token '{tok}' recurs in titles/bios across {len(sites)} verified platforms.",
            )
        )

    # 3. Category concentration clusters
    by_cat: dict[str, list[str]] = defaultdict(list)
    for p in active:
        by_cat[p.category].append(p.site)
    for cat, sites in sorted(by_cat.items(), key=lambda kv: -len(kv[1])):
        uniq = tuple(sorted(set(sites)))
        if len(uniq) >= 2:
            signals.append(
                CorrelationSignal(
                    kind="category_cluster",
                    value=cat,
                    sites=uniq,
                    strength="moderate" if len(uniq) >= 3 else "weak",
                    note=f"{len(uniq)} accounts clustered in '{cat}'.",
                )
            )

    return signals


def compute_exposure_score(profiles: Sequence[VerifiedProfile], correlations: Sequence[CorrelationSignal]) -> tuple[int, str]:
    """Compute a 0-100 digital footprint exposure score based on verified presence & correlation."""
    high_n = sum(1 for p in profiles if p.confidence == "high")
    med_n = sum(1 for p in profiles if p.confidence == "medium")
    blocked_n = sum(1 for p in profiles if p.confidence == "unverified_blocked")
    strong_corr = sum(1 for c in correlations if c.strength == "strong")
    categories = {p.category for p in profiles if p.confidence in ("high", "medium")}

    raw = (
        high_n * 11
        + med_n * 6
        + blocked_n * 3
        + len(categories) * 5
        + strong_corr * 7
    )
    score = max(0, min(100, int(raw)))
    if score >= 75:
        level = "High"
    elif score >= 45:
        level = "Elevated"
    elif score >= 20:
        level = "Moderate"
    else:
        level = "Low"
    return score, level


def verify_and_correlate(
    hits: Sequence[ProfileHit],
    *,
    perform_http_check: bool = True,
    max_workers: int = 10,
    timeout: float = 8.0,
) -> tuple[list[VerifiedProfile], list[CorrelationSignal], dict[str, int], dict[str, int], int, str]:
    """Verify all Sherlock hits concurrently and compute correlations + exposure score."""
    verified: list[VerifiedProfile] = []
    if hits:
        workers = max(1, min(max_workers, len(hits)))
        if perform_http_check and workers > 1:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [
                    pool.submit(verify_single_hit, h, perform_http_check=True, timeout=timeout)
                    for h in hits
                ]
                for fut in as_completed(futs):
                    verified.append(fut.result())
        else:
            verified = [
                verify_single_hit(h, perform_http_check=perform_http_check, timeout=timeout)
                for h in hits
            ]

    order = {"high": 0, "medium": 1, "unverified_blocked": 2, "low": 3, "likely_false_positive": 4}
    verified.sort(key=lambda p: (order.get(p.confidence, 9), -p.confidence_score, p.site.lower()))

    correlations = correlate_profiles(verified)
    cat_counts = dict(Counter(p.category for p in verified if p.confidence != "likely_false_positive"))
    conf_counts = dict(Counter(p.confidence for p in verified))
    score, level = compute_exposure_score(verified, correlations)
    return verified, correlations, cat_counts, conf_counts, score, level
