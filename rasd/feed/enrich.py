# SPDX-License-Identifier: AGPL-3.0-or-later
"""Enrichment: EPSS probability, CISA KEV membership, optional NVD lookups."""

from __future__ import annotations

from typing import Any, Iterable

import httpx

EPSS_API = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _get_json(url: str, params: dict[str, Any] | None = None, timeout: float = 20.0) -> Any:
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        response = client.get(url, params=params)
        response.raise_for_status()
        return response.json()


def fetch_epss(cve_ids: Iterable[str], chunk: int = 80) -> dict[str, float]:
    """Return ``{cve_id: epss_score}`` for the given CVEs (bulk API)."""
    ids = sorted(set(cve_ids))
    scores: dict[str, float] = {}
    for start in range(0, len(ids), chunk):
        batch = ids[start : start + chunk]
        try:
            data = _get_json(EPSS_API, {"cve": ",".join(batch), "limit": len(batch)})
        except Exception:  # noqa: BLE001
            continue
        for row in data.get("data", []) or []:
            try:
                scores[row["cve"]] = float(row["epss"])
            except (KeyError, TypeError, ValueError):
                continue
    return scores


def fetch_kev() -> set[str]:
    """Return the set of CVE IDs currently in CISA KEV."""
    try:
        data = _get_json(KEV_URL, timeout=45.0)
    except Exception:  # noqa: BLE001
        return set()
    return {
        item.get("cveID")
        for item in data.get("vulnerabilities", []) or []
        if item.get("cveID")
    }


def fetch_nvd(cve_id: str, api_key: str | None = None) -> dict[str, Any]:
    """Minimal NVD record (score, description, CPEs). Rate-limited without a key."""
    headers = {"apiKey": api_key} if api_key else {}
    try:
        with httpx.Client(timeout=30.0, headers=headers) as client:
            response = client.get(NVD_API, params={"cveId": cve_id})
            response.raise_for_status()
            data = response.json()
    except Exception:  # noqa: BLE001
        return {}
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return {}
    cve = vulns[0].get("cve", {})
    metrics = cve.get("metrics", {})
    score = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            score = metrics[key][0]["cvssData"].get("baseScore")
            break
    description = ""
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            description = desc.get("value", "")
            break
    return {"score": score, "description": description, "published": cve.get("published")}
