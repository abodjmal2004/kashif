# SPDX-License-Identifier: AGPL-3.0-or-later
"""OSV lookups (offline) and PoC artifact parsing."""

from __future__ import annotations

from types import SimpleNamespace

import httpx

from kashif import osv
from kashif.poc import best_artifact, build_messages, parse_artifacts, parse_verdict


def _vuln(vuln_id: str, package: str, events: list[dict], vector: str) -> dict:
    return {
        "id": vuln_id,
        "summary": f"{vuln_id} summary",
        "aliases": [vuln_id] if vuln_id.startswith("CVE-") else ["CVE-2099-0001"],
        "severity": [{"type": "CVSS_V3", "score": vector}],
        "affected": [
            {
                "package": {"name": package, "ecosystem": "WordPress:Plugin"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
    }


def test_cvss_score_matches_reference_values():
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H") == 8.8
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert osv.cvss3_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") == 1.8


def test_version_affected_ranges():
    assert osv.version_affected("3.5.0", [{"introduced": "0", "last_affected": "3.5.5"}])
    assert not osv.version_affected("3.6.0", [{"introduced": "0", "last_affected": "3.5.5"}])
    assert osv.version_affected("3.13.2", [{"introduced": "0", "fixed": "3.13.3"}])
    assert not osv.version_affected("3.13.3", [{"introduced": "0", "fixed": "3.13.3"}])
    assert osv.version_affected("3.6.1", [{"introduced": "3.6.1", "last_affected": "3.6.1"}])


def test_check_tech_filters_by_version(monkeypatch):
    vulns = [
        _vuln(
            "CVE-2022-29455",
            "elementor",
            [{"introduced": "0"}, {"last_affected": "3.5.5"}],
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N",
        ),
        _vuln(
            "CVE-2023-33922",
            "elementor",
            [{"introduced": "0"}, {"fixed": "3.13.3"}],
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
        ),
    ]
    monkeypatch.setattr(osv, "fetch_vulns", lambda *a, **k: vulns)

    old = osv.check_tech({"name": "elementor", "version": "3.5.0", "evidence": "wp plugin readme.txt stable tag"})
    assert [row["cve"] for row in old] == ["CVE-2022-29455", "CVE-2023-33922"]
    assert old[0]["severity"] == "medium"

    new = osv.check_tech({"name": "elementor", "version": "3.21.4", "evidence": "wp plugin readme.txt stable tag"})
    assert new == []


def test_ecosystem_mapping():
    assert osv.ecosystem_for({"name": "theme:kadence", "evidence": "x"}) == ("kadence", "WordPress:Theme")
    assert osv.ecosystem_for({"name": "WordPress", "evidence": "meta generator"}) == ("wordpress", "WordPress")
    assert osv.ecosystem_for({"name": "marker:nginx", "evidence": "x"}) is None


def test_fetch_vulns_posts_expected_body(monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = request.content.decode()
        return httpx.Response(200, json={"vulns": [{"id": "X"}]})

    real_client = httpx.Client
    monkeypatch.setattr(osv.httpx, "Client", lambda *a, **k: real_client(transport=httpx.MockTransport(handler)))
    assert osv.fetch_vulns("elementor", "WordPress:Plugin") == [{"id": "X"}]
    assert '"ecosystem":"WordPress:Plugin"' in seen["body"].replace(" ", "")


def test_parse_artifacts_and_best():
    rows = parse_artifacts(
        [
            "Nuclei template | 2026-12-09 | https://github.com/x/t.yaml",
            "Standalone PoC `[working]` | 2026-12-09 | https://github.com/dinosn/CVE-2026-1",
        ]
    )
    assert rows[1]["working"] is True
    assert best_artifact(rows)["url"].endswith("CVE-2026-1")


def test_build_messages_mentions_asset_and_parse_verdict():
    cve = SimpleNamespace(
        cve_id="CVE-2026-1",
        title="RCE",
        cvss=9.8,
        epss=0.4,
        kev=True,
        vuln_type="RCE",
        authentication="none",
        affected="plugin <= 1.2",
        impact="full takeover",
        artifacts=[],
    )
    asset = SimpleNamespace(value="https://shop.test", tech=[{"name": "elementor", "version": "3.5.0"}])
    messages = build_messages(cve, asset, [])
    assert "shop.test" in messages[1]["content"]
    assert "elementor 3.5.0" in messages[1]["content"]
    verdict = parse_verdict('{"verdict": "likely", "confidence": 0.8, "why": "version matches"}')
    assert verdict["verdict"] == "likely"
