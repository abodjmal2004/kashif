# SPDX-License-Identifier: AGPL-3.0-or-later
"""Blocked assets must never be reported as clean."""

from __future__ import annotations

import pytest

from kashif import db as dbmod
from kashif.db import CVE, Asset, Match, init_db, session
from kashif.match.matcher import match_all


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("KASHIF_HOME", str(tmp_path))
    monkeypatch.setenv("KASHIF_DATABASE", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setattr(dbmod, "db_url", lambda: f"sqlite:///{tmp_path / 'test.db'}")
    dbmod.reset_engine()
    init_db()
    yield tmp_path
    dbmod.reset_engine()


def seed(verdict: str) -> None:
    with session() as db:
        db.add(
            CVE(
                cve_id="CVE-2026-142640",
                cvss=9.8,
                products=[
                    {
                        "name": "FireBox WordPress plugin",
                        "tokens": ["firebox"],
                        "ranges": [{"lo": None, "hi": "3.1.17", "hi_inclusive": True}],
                    }
                ],
            )
        )
        db.add(
            Asset(
                kind="web",
                value="https://blocked.test",
                authorized=True,
                tech=[{"name": "firebox", "version": "3.1.10", "evidence": "readme"}],
                meta={"verdict": verdict, "verdict_reason": "HTTP 403, challenge page"},
            )
        )
        db.commit()


def test_blocked_asset_is_skipped_and_reported(temp_db):
    seed("blocked")
    skipped: list[dict] = []
    results = match_all(min_cvss=8.0, skipped=skipped)
    assert results == []
    assert len(skipped) == 1
    assert skipped[0]["verdict"] == "blocked"
    with session() as db:
        assert db.query(Match).count() == 0


def test_readable_asset_is_still_matched(temp_db):
    seed("ok")
    skipped: list[dict] = []
    results = match_all(min_cvss=8.0, skipped=skipped)
    assert [item["cve_id"] for item in results] == ["CVE-2026-142640"]
    assert skipped == []
