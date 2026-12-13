# SPDX-License-Identifier: AGPL-3.0-or-later
"""Match CVEs from the local feed against fingerprinted assets."""

from __future__ import annotations

import re
from typing import Any

from ..assets.probe import is_verified
from ..db import CVE, Asset, Match, session
from ..text import GENERIC_TOKENS

TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")


def _parse_version(value: str) -> tuple[int, ...] | None:
    match = re.search(r"(\d+(?:\.\d+)*)", value or "")
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    size = max(len(left), len(right))
    left = left + (0,) * (size - len(left))
    right = right + (0,) * (size - len(right))
    return (left > right) - (left < right)


def version_in_ranges(version: str, ranges: list[dict[str, Any]]) -> bool | None:
    """Return True/False, or None when the version cannot be parsed."""
    parsed = _parse_version(version)
    if parsed is None or not ranges:
        return None
    for item in ranges:
        low = _parse_version(item["lo"]) if item.get("lo") else None
        high = _parse_version(item["hi"]) if item.get("hi") else None
        if low is not None and _compare(parsed, low) < 0:
            continue
        if high is not None:
            comparison = _compare(parsed, high)
            if comparison > 0:
                continue
            if comparison == 0 and not item.get("hi_inclusive", True):
                continue
        return True
    return False


def _tech_tokens(tech: dict[str, Any]) -> set[str]:
    name = tech.get("name", "")
    if name.lower().startswith("marker:"):
        name = name.split(":", 1)[1]
    return {token.lower() for token in TOKEN_SPLIT_RE.split(name) if len(token) >= 3 and not token.isdigit()}


RARE_TOKEN_MAX_DF = 3


def token_document_frequency(cves: list[CVE]) -> dict[str, int]:
    """How many distinct CVEs mention each product token.

    Tokens shared by many products ("content", "server", "http") are useless
    for identification, so a match must include at least one rare token.
    """
    df: dict[str, int] = {}
    for cve in cves:
        seen: set[str] = set()
        for product in cve.products or []:
            seen.update(product.get("tokens", []))
        for token in seen:
            df[token] = df.get(token, 0) + 1
    return df


def _product_match(
    product: dict[str, Any],
    tech: dict[str, Any],
    df: dict[str, int] | None = None,
) -> bool:
    wanted = {token for token in product.get("tokens", []) if len(token) >= 4}
    if not wanted:
        return False
    haystack = TOKEN_SPLIT_RE.split(f"{tech.get('name', '')} {tech.get('evidence', '')}".lower())
    haystack_tokens = {token for token in haystack if token}
    common = wanted & haystack_tokens
    if not common:
        return False
    if df:
        return any(token not in GENERIC_TOKENS and df.get(token, 0) <= RARE_TOKEN_MAX_DF for token in common)
    return True


def match_asset(
    asset: Asset,
    cves: list[CVE],
    df: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """Return candidate matches for one asset."""
    results: list[dict[str, Any]] = []
    tech = asset.tech or []
    if not tech:
        return results

    for cve in cves:
        best: dict[str, Any] | None = None
        for product in cve.products or []:
            items = [item for item in tech if _product_match(product, item, df)]
            if not items:
                continue

            ranges = product.get("ranges") or []
            versioned = [item for item in items if item.get("version")]

            confidence = 0.0
            reason = ""
            if ranges and versioned:
                # A known version decides it: if every known version is out of
                # range, a vaguer marker match must not resurrect the finding.
                chosen = None
                verdict = None
                for item in versioned:
                    verdict = version_in_ranges(item["version"], ranges)
                    if verdict is not False:
                        chosen = item
                        break
                if chosen is None:
                    continue
                confidence = 0.9 if verdict else 0.4
                reason = (
                    f"{chosen['name']} {chosen['version']} inside affected range"
                    if verdict
                    else f"{chosen['name']} {chosen['version']} detected, version unparsable"
                )
            elif ranges:
                confidence = 0.5
                reason = f"{items[0]['name']} detected, version unknown"
            else:
                confidence = 0.45
                reason = f"{items[0]['name']} detected (no version constraint published)"

            if best is None or confidence > best["confidence"]:
                best = {
                    "cve_id": cve.cve_id,
                    "asset_id": asset.id,
                    "confidence": confidence,
                    "reason": reason,
                }
        if best:
            results.append(best)
    return results


def match_all(
    min_cvss: float = 0.0,
    asset_id: int | None = None,
    skipped: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Run matching for every (or one) asset and persist the results.

    Assets whose last scan was blocked or failed are skipped: they were never
    seen, so reporting "no matches" for them would be misleading.
    """
    results: list[dict[str, Any]] = []
    with session() as db:
        query = db.query(CVE)
        if min_cvss:
            query = query.filter(CVE.cvss >= min_cvss)
        cves = query.all()
        df = token_document_frequency(cves)

        assets = db.query(Asset).all()
        if asset_id is not None:
            assets = [asset for asset in assets if asset.id == asset_id]

        for asset in assets:
            if not is_verified(asset.meta):
                if skipped is not None:
                    meta = asset.meta or {}
                    skipped.append(
                        {
                            "asset_id": asset.id,
                            "value": asset.value,
                            "verdict": meta.get("verdict") or "unscanned",
                            "reason": meta.get("verdict_reason") or meta.get("error") or "not scanned yet",
                        }
                    )
                continue
            candidates = match_asset(asset, cves, df)
            fresh_ids = {candidate["cve_id"] for candidate in candidates}
            stale = (
                db.query(Match).filter(Match.asset_id == asset.id, Match.cve_id.notin_(fresh_ids)).all()
                if fresh_ids
                else db.query(Match).filter(Match.asset_id == asset.id).all()
            )
            for row in stale:
                db.delete(row)

            for candidate in candidates:
                existing = (
                    db.query(Match)
                    .filter(Match.cve_id == candidate["cve_id"], Match.asset_id == asset.id)
                    .one_or_none()
                )
                if existing is None:
                    db.add(Match(**candidate))
                else:
                    existing.confidence = candidate["confidence"]
                    existing.reason = candidate["reason"]
                results.append(candidate)
        db.commit()
    return results
