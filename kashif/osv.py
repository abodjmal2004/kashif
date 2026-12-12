# SPDX-License-Identifier: AGPL-3.0-or-later
"""Version-aware vulnerability lookup through OSV.dev.

The local CVE feed only mirrors the last few monthly reports, so an old
WordPress plugin or an unpatched core version can look clean simply because
its CVE is not in the window. OSV.dev keeps the whole history (including
Wordfence's WordPress data), so every detected technology *and version* is
checked against it here.

OSV's server-side version matching does not work for the WordPress
ecosystems, so the ranges are filtered locally.
"""

from __future__ import annotations

import math
import re
from typing import Any

import httpx

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
VERSION_RE = re.compile(r"(\d+(?:\.\d+)*)")

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


def _version_tuple(value: str) -> tuple[int, ...] | None:
    match = VERSION_RE.search(value or "")
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _cmp(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    size = max(len(left), len(right))
    left = left + (0,) * (size - len(left))
    right = right + (0,) * (size - len(right))
    return (left > right) - (left < right)


def ecosystem_for(tech: dict[str, Any]) -> tuple[str, str] | None:
    """Map a detected technology to an (OSV package name, ecosystem) pair."""
    name = str(tech.get("name") or "").strip()
    if not name:
        return None
    lowered = name.lower()
    if lowered.startswith("marker:"):
        return None
    if lowered.startswith("theme:"):
        return lowered.split(":", 1)[1], "WordPress:Theme"
    if lowered in {"wordpress", "wordpress core"}:
        return "wordpress", "WordPress"
    # Plugin slugs come from /wp-content/plugins/<slug>/ references.
    if tech.get("evidence", "").startswith("wp plugin"):
        return lowered, "WordPress:Plugin"
    return None


def fetch_vulns(package: str, ecosystem: str, timeout: float = 20.0) -> list[dict[str, Any]]:
    """Every advisory OSV knows for a package (no version filter)."""
    body = {"package": {"name": package, "ecosystem": ecosystem}}
    with httpx.Client(timeout=timeout) as client:
        response = client.post(OSV_QUERY_URL, json=body)
        response.raise_for_status()
        return response.json().get("vulns", []) or []


def _ranges_for(vuln: dict[str, Any], package: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for affected in vuln.get("affected", []) or []:
        pkg = affected.get("package", {}) or {}
        if pkg.get("name", "").lower() != package.lower():
            continue
        for item in affected.get("ranges", []) or []:
            events = item.get("events", []) or []
            current: dict[str, Any] = {}
            for event in events:
                if "introduced" in event:
                    current = {"introduced": event["introduced"]}
                elif "fixed" in event:
                    current["fixed"] = event["fixed"]
                    out.append(current)
                    current = {}
                elif "last_affected" in event:
                    current["last_affected"] = event["last_affected"]
                    out.append(current)
                    current = {}
            if current:
                out.append(current)
    return out


def version_affected(version: str, ranges: list[dict[str, Any]]) -> bool:
    """True when ``version`` falls inside any OSV range for this package."""
    parsed = _version_tuple(version)
    if parsed is None:
        return False
    for item in ranges:
        introduced = item.get("introduced", "0")
        if introduced not in {"0", "*"}:
            low = _version_tuple(introduced)
            if low is not None and _cmp(parsed, low) < 0:
                continue
        if "last_affected" in item:
            high = _version_tuple(item["last_affected"])
            if high is not None and _cmp(parsed, high) > 0:
                continue
            return True
        if "fixed" in item:
            fixed = _version_tuple(item["fixed"])
            if fixed is not None and _cmp(parsed, fixed) >= 0:
                continue
            return True
        return True
    return False


CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss3_score(vector: str) -> float | None:
    """Base score from a CVSS v3.x vector string."""
    if "CVSS:3" not in vector:
        return None
    parts = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        scope_changed = parts.get("S") == "C"
        av = CVSS3_WEIGHTS["AV"][parts["AV"]]
        ac = CVSS3_WEIGHTS["AC"][parts["AC"]]
        pr = CVSS3_WEIGHTS["PR"]["C" if scope_changed else "U"][parts["PR"]]
        ui = CVSS3_WEIGHTS["UI"][parts["UI"]]
        conf = CVSS3_WEIGHTS["C"][parts["C"]]
        integ = CVSS3_WEIGHTS["I"][parts["I"]]
        avail = CVSS3_WEIGHTS["A"][parts["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - conf) * (1 - integ) * (1 - avail)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    base = 1.08 * (impact + exploitability) if scope_changed else impact + exploitability
    base = min(base, 10.0)
    # CVSS v3.1 Roundup: smallest one-decimal number >= base.
    return math.ceil(base * 10) / 10


def severity_of(vuln: dict[str, Any]) -> tuple[str, float | None]:
    """(label, score) from the CVSS vector, falling back to database_specific."""
    data = vuln.get("database_specific") or {}
    label = str(data.get("severity") or "").lower()
    score = None
    for item in vuln.get("severity", []) or []:
        score = cvss3_score(str(item.get("score") or ""))
        if score is not None:
            break
    if score is None:
        for key in ("cvss", "cvss_score"):
            if isinstance(data.get(key), (int, float)):
                score = float(data[key])
    if score is not None:
        if score >= 9.0:
            return "critical", score
        if score >= 7.0:
            return "high", score
        if score >= 4.0:
            return "medium", score
        return "low", score
    if label in SEVERITY_ORDER:
        return label, None
    return "unknown", None


def fixed_in(vuln: dict[str, Any], package: str) -> str | None:
    fixed = [item.get("fixed") for item in _ranges_for(vuln, package) if item.get("fixed")]
    return fixed[0] if fixed else None


def check_tech(tech: dict[str, Any], timeout: float = 20.0) -> list[dict[str, Any]]:
    """Advisories that apply to this exact technology version."""
    version = tech.get("version")
    target = ecosystem_for(tech)
    if not version or not target:
        return []
    package, ecosystem = target
    findings: list[dict[str, Any]] = []
    for vuln in fetch_vulns(package, ecosystem, timeout=timeout):
        ranges = _ranges_for(vuln, package)
        if not version_affected(str(version), ranges):
            continue
        label, score = severity_of(vuln)
        aliases = [alias for alias in vuln.get("aliases", []) or [] if alias.startswith("CVE-")]
        findings.append(
            {
                "id": vuln.get("id"),
                "cve": aliases[0] if aliases else vuln.get("id"),
                "product": package,
                "version": str(version),
                "ecosystem": ecosystem,
                "severity": label,
                "score": score,
                "fixed_in": fixed_in(vuln, package),
                "summary": (vuln.get("summary") or "").strip()[:200],
                "details": (vuln.get("details") or "").strip()[:400],
                "url": f"https://osv.dev/vulnerability/{vuln.get('id')}",
            }
        )
    findings.sort(key=lambda item: (-SEVERITY_ORDER.get(item["severity"], 0), item["id"] or ""))
    return findings
