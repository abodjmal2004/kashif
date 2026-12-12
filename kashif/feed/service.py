# SPDX-License-Identifier: AGPL-3.0-or-later
"""Feed sync: download -> parse -> upsert -> enrich."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from ..config import load_config
from ..db import CVE, init_db, session
from .enrich import fetch_epss, fetch_kev
from .source import fetch_all

COLUMNS = {
    "cve_id",
    "title",
    "status",
    "tier",
    "tier_label",
    "cvss",
    "cvss_vector",
    "vuln_type",
    "authentication",
    "affected",
    "products",
    "artifacts",
    "impact",
    "shodan_query",
    "cve_url",
    "source",
    "month",
    "added_on",
    "first_exploit",
}


def upsert_records(records: list[dict[str, Any]], enrich: bool = True) -> dict[str, int]:
    """Insert or update parsed CVE records. Returns counters."""
    init_db()
    created = updated = 0
    with session() as db:
        for record in records:
            payload = {key: record[key] for key in COLUMNS if key in record}
            existing = db.get(CVE, payload["cve_id"])
            if existing is None:
                db.add(CVE(**payload))
                created += 1
            else:
                for key, value in payload.items():
                    setattr(existing, key, value)
                updated += 1
        db.commit()

        stats = {"created": created, "updated": updated, "epss": 0, "kev": 0}
        if not enrich:
            return stats

        cfg = load_config()["enrich"]
        cve_ids = [row.cve_id for row in db.scalars(select(CVE)).all()]

        if cfg.get("epss"):
            scores = fetch_epss(cve_ids)
            for row in db.scalars(select(CVE)).all():
                if row.cve_id in scores:
                    row.epss = scores[row.cve_id]
                    stats["epss"] += 1
            db.commit()

        if cfg.get("kev"):
            kev = fetch_kev()
            if kev:
                for row in db.scalars(select(CVE)).all():
                    flag = row.cve_id in kev
                    if flag and not row.kev:
                        stats["kev"] += 1
                    row.kev = flag or row.kev
                db.commit()

    return stats


def sync(months_back: int | None = None, repo: str | None = None, enrich: bool = True) -> dict[str, Any]:
    """Full feed sync from CVE-Watch."""
    cfg = load_config()
    months = months_back or int(cfg["feed"]["months_back"])
    records = fetch_all(repo=repo, months_back=months)
    stats = upsert_records(records, enrich=enrich)
    stats["records"] = len(records)
    stats["months"] = months
    return stats
