# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fetch CVE-Watch monthly reports from GitHub (raw markdown, no scraping)."""

from __future__ import annotations

from datetime import date
from typing import Any

import httpx

from ..config import load_config

GITHUB_API = "https://api.github.com"
RAW_BASE = "https://raw.githubusercontent.com"


def _client(timeout: float = 30.0) -> httpx.Client:
    cfg = load_config()
    return httpx.Client(
        timeout=timeout,
        follow_redirects=True,
        headers={
            "User-Agent": cfg["http"]["user_agent"],
            "Accept": "application/vnd.github+json",
        },
    )


def list_months(repo: str, limit: int = 3) -> list[str]:
    """Return the most recent report months (``YYYY-MM``), newest first."""
    try:
        with _client() as client:
            response = client.get(f"{GITHUB_API}/repos/{repo}/contents/reports")
            response.raise_for_status()
            entries = response.json()
        months = sorted(
            {
                item["name"][:-3]
                for item in entries
                if isinstance(item, dict)
                and item.get("name", "").endswith(".md")
                and item["name"][:4].isdigit()
            },
            reverse=True,
        )
        if months:
            return months[:limit]
    except Exception:  # noqa: BLE001 - offline / rate-limited fallback
        pass

    today = date.today()
    months = []
    year, month = today.year, today.month
    for _ in range(limit):
        months.append(f"{year:04d}-{month:02d}")
        month -= 1
        if month == 0:
            year, month = year - 1, 12
    return months


def fetch_month(repo: str, month: str) -> str:
    """Download one monthly report as raw markdown."""
    url = f"{RAW_BASE}/{repo}/main/reports/{month}.md"
    with _client() as client:
        response = client.get(url)
        response.raise_for_status()
        return response.text


def fetch_all(repo: str | None = None, months_back: int = 2) -> list[dict[str, Any]]:
    """Download and parse the last ``months_back`` monthly reports."""
    from .parse import parse_report

    cfg = load_config()
    repo = repo or cfg["feed"]["cvewatch_repo"]
    records: list[dict[str, Any]] = []
    for month in list_months(repo, limit=months_back):
        try:
            text = fetch_month(repo, month)
        except Exception:  # noqa: BLE001
            continue
        records.extend(parse_report(text, month=month, source="cvewatch"))
    return records
