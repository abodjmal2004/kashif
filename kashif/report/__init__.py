# SPDX-License-Identifier: AGPL-3.0-or-later
"""Turn stored matches into a report a human can act on (Markdown or JSON)."""

from __future__ import annotations

from typing import Any

from ..db import CVE, Asset, Match, session, utcnow

SEVERITY_BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.0, "low"))


def severity(cvss: float | None) -> str:
    """Map a CVSS score to the usual severity band."""
    score = cvss or 0.0
    for floor, name in SEVERITY_BANDS:
        if score >= floor:
            return name
    return "low"


def collect(min_confidence: float = 0.0, asset_id: int | None = None) -> dict[str, Any]:
    """Read stored matches and group them by asset, newest CVE first."""
    with session() as db:
        query = (
            db.query(Match, CVE, Asset)
            .join(CVE, Match.cve_id == CVE.cve_id)
            .join(Asset, Match.asset_id == Asset.id)
            .filter(Match.confidence >= min_confidence)
        )
        if asset_id is not None:
            query = query.filter(Match.asset_id == asset_id)
        rows = query.all()
    by_asset: dict[int, dict[str, Any]] = {}
    for match, cve, asset in rows:
        bucket = by_asset.setdefault(
            asset.id,
            {
                "asset_id": asset.id,
                "value": asset.value,
                "kind": asset.kind,
                "label": asset.label,
                "authorized": asset.authorized,
                "findings": [],
                "known": list((asset.meta or {}).get("osv") or []),
            },
        )
        bucket["findings"].append(
            {
                "cve_id": cve.cve_id,
                "title": cve.title,
                "cvss": cve.cvss,
                "severity": severity(cve.cvss),
                "epss": cve.epss,
                "kev": cve.kev,
                "tier": cve.tier,
                "confidence": round(match.confidence, 2),
                "status": match.status,
                "reason": match.reason,
                "cve_url": cve.cve_url,
                "shodan_query": cve.shodan_query,
            }
        )

    with session() as db:
        scanned = db.query(Asset).all()
    for asset in scanned:
        known = list((asset.meta or {}).get("osv") or [])
        if not known:
            continue
        if asset_id is not None and asset.id != asset_id:
            continue
        bucket = by_asset.setdefault(
            asset.id,
            {
                "asset_id": asset.id,
                "value": asset.value,
                "kind": asset.kind,
                "label": asset.label,
                "authorized": asset.authorized,
                "findings": [],
                "known": known,
            },
        )
        bucket["known"] = known

    assets = sorted(by_asset.values(), key=lambda item: item["asset_id"])
    for item in assets:
        item["findings"].sort(key=lambda f: (-(f["cvss"] or 0), -f["confidence"]))

    findings = [f for item in assets for f in item["findings"]]
    known_count = sum(len(item.get("known") or []) for item in assets)
    counts = dict.fromkeys(("critical", "high", "medium", "low"), 0)
    for finding in findings:
        counts[finding["severity"]] += 1

    return {
        "generated_at": utcnow().isoformat(timespec="seconds"),
        "tool": "kashif",
        "min_confidence": min_confidence,
        "totals": {"assets": len(assets), "findings": len(findings), "known": known_count, **counts},
        "assets": assets,
    }


def to_markdown(report: dict[str, Any]) -> str:
    """Render a report as Markdown, one section per asset."""
    totals = report["totals"]
    lines = [
        "# Kashif report",
        "",
        f"Generated {report['generated_at']} · confidence ≥ {report['min_confidence']:.2f}",
        "",
        "| Critical | High | Medium | Low | Feed matches | OSV findings | Assets |",
        "|---:|---:|---:|---:|---:|---:|---:|",
        f"| {totals['critical']} | {totals['high']} | {totals['medium']} | {totals['low']} "
        f"| {totals['findings']} | {totals.get('known', 0)} | {totals['assets']} |",
        "",
    ]
    if not report["assets"]:
        lines += ["No matches stored yet. Run `kashif feed sync` and `kashif match run` first.", ""]
        return "\n".join(lines)

    for asset in report["assets"]:
        label = f" ({asset['label']})" if asset["label"] else ""
        lines += [f"## #{asset['asset_id']} {asset['value']}{label}", ""]
        if not asset["authorized"]:
            lines += ["> Not marked as authorized — validate only after confirming written permission.", ""]
        if asset["findings"]:
            lines += [
                "| CVE | Title | Severity | CVSS | EPSS | KEV | Confidence |",
                "|---|---|---|---:|---:|---|---:|",
            ]
        else:
            lines += ["No match from the local CVE feed for this asset.", ""]
        for finding in asset["findings"]:
            cvss = f"{finding['cvss']:.1f}" if finding["cvss"] else "-"
            epss = f"{finding['epss'] * 100:.1f}%" if finding["epss"] is not None else "-"
            cve = f"[{finding['cve_id']}]({finding['cve_url']})" if finding["cve_url"] else finding["cve_id"]
            title = finding["title"].replace("|", "\\|")
            lines.append(
                f"| {cve} | {title} | {finding['severity']} | {cvss} | {epss} | {'yes' if finding['kev'] else '-'} "
                f"| {finding['confidence']:.2f} |"
            )
        known = asset.get("known") or []
        if known:
            lines += ["### Known vulnerabilities for the detected versions (OSV)", ""]
            lines += [
                "| Severity | Score | Product | Version | Fixed in | CVE | Exposure | Summary |",
                "|---|---|---|---|---|---|---|---|",
            ]
            for row in known:
                summary = (row.get("summary") or "").replace("|", "\\|")
                cve = f"[{row['cve']}]({row['url']})" if row.get("url") else (row.get("cve") or "")
                exposure = row.get("exposure") or {}
                label = exposure.get("status", "-")
                if exposure.get("reason"):
                    label = f"{label}: {exposure['reason']}".replace("|", "\\|")
                lines.append(
                    f"| {row['severity']} | {row['score'] if row['score'] is not None else '-'} | "
                    f"{row['product']} | {row['version']} | {row['fixed_in'] or '-'} | {cve} | {label} | {summary} |"
                )
            lines.append("")
        lines.append("")
    return "\n".join(lines)
