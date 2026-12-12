# SPDX-License-Identifier: AGPL-3.0-or-later
"""Report export: grouping, severity bands and Markdown escaping."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from kashif.cli import app
from kashif.db import CVE, Asset, Match, init_db, reset_engine, session
from kashif.report import collect, severity, to_markdown

runner = CliRunner()


def _seed(tmp_path, monkeypatch):
    monkeypatch.setenv("KASHIF_HOME", str(tmp_path))
    reset_engine()
    init_db()
    with session() as db:
        web = Asset(kind="web", value="shop.example.com", label="storefront", authorized=True)
        api = Asset(kind="api", value="api.example.com", authorized=False)
        db.add_all([web, api])
        db.add(
            CVE(
                cve_id="CVE-2026-0001",
                title="RCE in a plugin | with a pipe",
                cvss=9.8,
                epss=0.42,
                kev=True,
                tier=1,
                cve_url="https://example.test/cve",
            )
        )
        db.add(CVE(cve_id="CVE-2026-0002", title="XSS", cvss=4.1, epss=None, kev=False, tier=2))
        db.commit()
        db.add(Match(cve_id="CVE-2026-0001", asset_id=web.id, confidence=0.9, reason="plugin path found"))
        db.add(Match(cve_id="CVE-2026-0002", asset_id=api.id, confidence=0.5, reason="header guess"))
        db.commit()


def test_severity_bands():
    assert severity(9.8) == "critical"
    assert severity(7.2) == "high"
    assert severity(5.0) == "medium"
    assert severity(None) == "low"


def test_collect_groups_by_asset_and_filters(tmp_path, monkeypatch):
    _seed(tmp_path, monkeypatch)
    report = collect(min_confidence=0.6)
    assert report["totals"]["findings"] == 1
    assert report["totals"]["critical"] == 1
    assert [asset["value"] for asset in report["assets"]] == ["shop.example.com"]
    assert report["assets"][0]["findings"][0]["cve_id"] == "CVE-2026-0001"


def test_markdown_escapes_pipes_and_marks_unauthorized(tmp_path, monkeypatch):
    _seed(tmp_path, monkeypatch)
    text = to_markdown(collect())
    assert (
        "| [CVE-2026-0001](https://example.test/cve) | RCE in a plugin \\| with a pipe | critical | 9.8 | 42.0% | yes | 0.90 |"
        in text
    )
    assert "with a pipe" in text and "plugin | with a pipe" not in text
    assert "Not marked as authorized" in text


def test_cli_writes_json_report(tmp_path, monkeypatch):
    _seed(tmp_path, monkeypatch)
    out = tmp_path / "report.json"
    result = runner.invoke(app, ["report", "--format", "json", "--output", str(out)])
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["tool"] == "kashif"
    assert data["totals"]["findings"] == 2


def test_cli_rejects_unknown_format(tmp_path, monkeypatch):
    _seed(tmp_path, monkeypatch)
    result = runner.invoke(app, ["report", "--format", "pdf"])
    assert result.exit_code == 2


def test_report_includes_osv_findings_without_matches(monkeypatch, tmp_path):
    from kashif.db import reset_engine
    from kashif.report import collect, to_markdown

    monkeypatch.setenv("KASHIF_HOME", str(tmp_path))
    reset_engine()
    init_db()
    with session() as db:
        asset = Asset(kind="web", value="shop.example.com", authorized=True)
        asset.meta = {
            "osv": [
                {
                    "id": "CVE-2026-131788",
                    "cve": "CVE-2026-131788",
                    "product": "kadence",
                    "version": "1.2.16",
                    "severity": "high",
                    "score": 7.1,
                    "fixed_in": "1.6.0.1",
                    "summary": "Kadence theme <= 1.6.0 XSS",
                    "url": "https://osv.dev/vulnerability/CVE-2026-131788",
                }
            ]
        }
        db.add(asset)
        db.commit()

    report = collect()
    text = to_markdown(report)
    assert report["totals"]["known"] == 1
    assert report["totals"]["findings"] == 0
    assert "Known vulnerabilities for the detected versions" in text
    assert "[CVE-2026-131788](https://osv.dev/vulnerability/CVE-2026-131788)" in text
    assert "No match from the local CVE feed" in text
