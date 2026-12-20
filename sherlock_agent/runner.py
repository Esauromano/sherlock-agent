"""Safe wrapper around sherlock-project CLI and its bundled site catalog."""

from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

from .models import ProfileHit

_SAFE_USERNAME_RE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")

HIGH_SIGNAL_SITES: tuple[str, ...] = (
    "GitHub",
    "GitLab",
    "Bitbucket",
    "HuggingFace",
    "Reddit",
    "HackerNews",
    "Medium",
    "Dev.to",
    "Keybase",
    "PyPI",
    "npm",
    "Docker Hub",
    "StackOverflow",
    "YouTube",
    "Twitch",
    "Telegram",
    "Instagram",
    "TikTok",
    "Pinterest",
    "Vimeo",
    "Spotify",
    "Linktree",
    "Mastodon",
    "Bluesky",
    "Substack",
)


def validate_username(username: str) -> str:
    clean = (username or "").strip().lstrip("@")
    if not clean or not _SAFE_USERNAME_RE.match(clean):
        raise ValueError(
            f"Invalid username '{username}': only alphanumeric, '.', '_' and '-' (1-64 chars) are allowed."
        )
    return clean


def _sherlock_data_json_path() -> Path:
    import sherlock_project

    return Path(sherlock_project.__file__).resolve().parent / "resources" / "data.json"


def get_sherlock_version() -> str:
    try:
        from importlib.metadata import version

        return version("sherlock-project")
    except Exception:
        return "unknown"


def list_supported_sites(
    query: str = "",
    *,
    include_nsfw: bool = False,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """List platforms from sherlock-project's bundled resources/data.json."""
    raw = json.loads(_sherlock_data_json_path().read_text(encoding="utf-8"))
    q = (query or "").strip().lower()
    results: list[dict[str, Any]] = []

    for name, meta in raw.items():
        if name.startswith("$") or not isinstance(meta, dict):
            continue
        is_nsfw = bool(meta.get("isNSFW", False))
        if is_nsfw and not include_nsfw:
            continue
        url_main = str(meta.get("urlMain") or "")
        url_tpl = str(meta.get("url") or "")
        if q and q not in name.lower() and q not in url_main.lower():
            continue
        results.append(
            {
                "site": name,
                "url_main": url_main,
                "url_template": url_tpl,
                "is_nsfw": is_nsfw,
                "error_type": str(meta.get("errorType") or ""),
            }
        )

    results.sort(key=lambda item: item["site"].lower())
    return results[: max(1, min(int(limit), 1000))]


def resolve_sherlock_executable() -> list[str]:
    """Locate the sherlock binary inside the active virtualenv or PATH."""
    venv_bin = Path(sys.executable).resolve().parent / "sherlock"
    if venv_bin.is_file():
        return [str(venv_bin)]
    found = shutil.which("sherlock")
    if found:
        return [found]
    return [sys.executable, "-m", "sherlock_project"]


def parse_sherlock_csv(csv_path: Path) -> list[ProfileHit]:
    """Parse structured CSV emitted by `sherlock --csv` into ProfileHit objects."""
    hits: list[ProfileHit] = []
    if not csv_path.is_file():
        return hits

    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            exists = str(row.get("exists") or "").strip()
            if exists.lower() != "claimed":
                continue
            url_user = str(row.get("url_user") or "").strip()
            site = str(row.get("name") or "").strip()
            username = str(row.get("username") or "").strip()
            if not site or not url_user:
                continue
            status_raw = str(row.get("http_status") or "").strip()
            time_raw = str(row.get("response_time_s") or "").strip()
            http_status = int(status_raw) if status_raw.isdigit() else None
            try:
                resp_time = float(time_raw) if time_raw else None
            except ValueError:
                resp_time = None
            hits.append(
                ProfileHit(
                    username=username,
                    site=site,
                    url_user=url_user,
                    url_main=str(row.get("url_main") or "").strip(),
                    http_status=http_status,
                    response_time_s=resp_time,
                    exists_raw=exists,
                )
            )
    return hits


def run_sherlock_scan(
    usernames: Sequence[str],
    *,
    sites: Sequence[str] | None = None,
    timeout: int = 12,
    include_nsfw: bool = False,
    proxy: str | None = None,
    max_process_seconds: int = 180,
) -> tuple[list[ProfileHit], list[str]]:
    """Run sherlock-project in an isolated temp output folder and return parsed hits + warnings."""
    clean_users = [validate_username(u) for u in usernames]
    if not clean_users:
        raise ValueError("At least one username is required.")

    warnings: list[str] = []
    cmd = resolve_sherlock_executable() + [
        "--local",
        "--no-color",
        "--csv",
        "--timeout",
        str(max(3, min(int(timeout), 60))),
    ]
    if include_nsfw:
        cmd.append("--nsfw")
    if proxy:
        cmd.extend(["--proxy", proxy])

    # Filter requested sites against bundled catalog so typos produce clean warnings
    if sites:
        catalog = {s["site"].lower(): s["site"] for s in list_supported_sites(include_nsfw=True, limit=1000)}
        matched: list[str] = []
        for s in sites:
            canonical = catalog.get(s.strip().lower())
            if canonical:
                matched.append(canonical)
            else:
                warnings.append(f"Site '{s}' not found in sherlock-project catalog; skipped.")
        for s in matched:
            cmd.extend(["--site", s])

    with tempfile.TemporaryDirectory(prefix="sherlock_agent_") as tmp:
        tmp_dir = Path(tmp)
        cmd.extend(["--folderoutput", str(tmp_dir)])
        cmd.extend(clean_users)

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=max_process_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            warnings.append(
                f"Sherlock scan reached {max_process_seconds}s ceiling; partial CSV results (if any) were collected."
            )
        else:
            if proc.returncode != 0 and proc.stderr.strip():
                warnings.append(f"Sherlock exited with code {proc.returncode}: {proc.stderr.strip()[:240]}")

        all_hits: list[ProfileHit] = []
        seen: set[tuple[str, str]] = set()
        for csv_file in sorted(tmp_dir.glob("*.csv")):
            for hit in parse_sherlock_csv(csv_file):
                key = (hit.username.lower(), hit.site.lower())
                if key not in seen:
                    seen.add(key)
                    all_hits.append(hit)

        # Fallback: if sherlock wrote stdout `[+] Site: URL` without CSV (e.g., partial timeout)
        if not all_hits and "proc" in locals() and proc.stdout:
            line_re = re.compile(r"^\[\+\]\s+([^:]+):\s+(https?://\S+)\s*$")
            default_user = clean_users[0]
            for line in proc.stdout.splitlines():
                m = line_re.match(line.strip())
                if m:
                    site, url = m.group(1).strip(), m.group(2).strip()
                    key = (default_user.lower(), site.lower())
                    if key not in seen:
                        seen.add(key)
                        all_hits.append(ProfileHit(username=default_user, site=site, url_user=url))

    return all_hits, warnings
