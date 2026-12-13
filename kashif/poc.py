# SPDX-License-Identifier: AGPL-3.0-or-later
"""Public proof-of-concept discovery and LLM triage.

The CVE-Watch feed already records which public artifacts exist for each CVE
(a Nuclei template, a standalone PoC, whether it is marked "working"). Those
strings were stored but never surfaced; this module parses them and asks the
configured model to judge whether the artifact is usable against a specific
asset.
"""

from __future__ import annotations

import json
import re
from typing import Any

ARTIFACT_RE = re.compile(r"^(?P<kind>[^|]+?)\s*\|\s*(?P<date>\d{4}-\d{2}-\d{2})\s*\|\s*(?P<url>\S+)")

TRIAGE_PROMPT = """You are a vulnerability analyst triaging one CVE for one specific asset.

CVE: {cve_id}
Title: {title}
CVSS: {cvss} | EPSS: {epss} | CISA KEV: {kev}
Vulnerability type: {vuln_type}
Authentication required: {authentication}
Affected: {affected}
Impact: {impact}

Asset: {asset}
Detected technologies: {tech}

Public artifacts:
{artifacts}

Answer with JSON only:
{{
  "verdict": "likely" | "unlikely" | "unknown",
  "confidence": 0.0-1.0,
  "why": "one or two sentences, referencing the asset's detected versions",
  "preconditions": ["..."],
  "safe_check": "a read-only request or check a defender can run to confirm exposure without exploiting",
  "next_step": "what to do if this is confirmed"
}}"""


def parse_artifacts(artifacts: list[str] | None) -> list[dict[str, Any]]:
    """Turn feed artifact strings into structured rows."""
    rows: list[dict[str, Any]] = []
    for raw in artifacts or []:
        text = str(raw).strip()
        if not text:
            continue
        match = ARTIFACT_RE.match(text)
        if match:
            kind = match.group("kind").strip()
            rows.append(
                {
                    "kind": kind,
                    "date": match.group("date"),
                    "url": match.group("url"),
                    "working": "working" in kind.lower(),
                    "detection_only": "detection" in kind.lower(),
                }
            )
        else:
            rows.append({"kind": text, "date": "", "url": "", "working": False, "detection_only": False})
    return rows


def best_artifact(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Prefer a working standalone exploit, then any standalone, then a template."""
    ranked = sorted(
        rows,
        key=lambda row: (
            row["working"] and not row["detection_only"],
            not row["detection_only"],
            row["kind"].lower().startswith("standalone"),
            row["date"],
        ),
        reverse=True,
    )
    return ranked[0] if ranked else None


def _artifact_lines(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "(none recorded in the feed)"
    return "\n".join(f"- {row['kind']} ({row['date']}): {row['url']}" for row in rows)


def build_messages(cve: Any, asset: Any, rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    tech = (
        ", ".join(f"{item.get('name')} {item.get('version') or ''}".strip() for item in (asset.tech or [])) or "unknown"
    )
    prompt = TRIAGE_PROMPT.format(
        cve_id=cve.cve_id,
        title=cve.title,
        cvss=cve.cvss,
        epss=cve.epss,
        kev="yes" if cve.kev else "no",
        vuln_type=cve.vuln_type,
        authentication=cve.authentication,
        affected=cve.affected[:800],
        impact=cve.impact[:800],
        asset=asset.value,
        tech=tech,
        artifacts=_artifact_lines(rows),
    )
    return [
        {"role": "system", "content": "You triage CVEs for defenders. Be conservative and concrete."},
        {"role": "user", "content": prompt},
    ]


def parse_verdict(text: str) -> dict[str, Any]:
    """Pull the JSON object out of a model answer."""
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        return {"verdict": "unknown", "confidence": 0.0, "why": text.strip()[:500], "raw": text}
    try:
        data = json.loads(match.group(0))
    except json.JSONDecodeError:
        return {"verdict": "unknown", "confidence": 0.0, "why": text.strip()[:500], "raw": text}
    data.setdefault("verdict", "unknown")
    data.setdefault("confidence", 0.0)
    data["raw"] = text
    return data
