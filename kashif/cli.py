# SPDX-License-Identifier: AGPL-3.0-or-later
"""Kashif command line interface."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .assets.fingerprint import fingerprint, signatures_from_cve
from .assets.probe import (
    VERDICT_OK,
    discover_paths,
    is_verified,
    posture_for,
)
from .assets.transport import make_client
from .config import home, init_config, load_config, models_path
from .db import CVE, Asset, Match, init_db, session, utcnow
from .exposure import assess
from .exposure import gather as gather_exposure
from .feed.service import sync
from .llm.client import LLMError, add_provider, chat, list_providers, test_provider
from .match.matcher import match_all
from .osv import SEVERITY_ORDER, check_tech
from .poc import build_messages, parse_artifacts, parse_verdict
from .report import collect as collect_report
from .report import to_markdown

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Kashif - AI-assisted, exploit-aware vulnerability validation engine.",
)
feed_app = typer.Typer(no_args_is_help=True, help="Inspect and sync the CVE feed.")
assets_app = typer.Typer(no_args_is_help=True, help="Manage your authorized asset inventory.")
match_app = typer.Typer(no_args_is_help=True, help="Match feed CVEs against your assets.")
models_app = typer.Typer(no_args_is_help=True, help="Configure LLM providers, keys and roles.")

app.add_typer(feed_app, name="feed")
app.add_typer(assets_app, name="assets")
app.add_typer(match_app, name="match")
app.add_typer(models_app, name="models")

console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"kashif {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(False, "--version", callback=_version_callback, is_eager=True, help="Show version."),
    user_agent: str | None = typer.Option(None, "--user-agent", help="Override the User-Agent for scan requests."),
    cookie: str | None = typer.Option(
        None, "--cookie", help="Cookie header to send (e.g. a cf_clearance you obtained yourself)."
    ),
    header: list[str] | None = typer.Option(
        None, "-H", "--header", help="Extra request header 'Name: value'. Repeatable."
    ),
    browser: bool = typer.Option(
        False, "--browser", help="Send scan requests through Chromium (needed behind a JS challenge)."
    ),
) -> None:
    """Authorized testing only. Only scan systems you own or have written permission to test."""
    if user_agent:
        os.environ["KASHIF_HTTP_USER_AGENT"] = user_agent
    if cookie:
        os.environ["KASHIF_HTTP_COOKIE"] = cookie
    if browser:
        os.environ["KASHIF_HTTP_BROWSER"] = "1"
    if header:
        merged: dict[str, str] = {}
        for item in header:
            name, _, value = item.partition(":")
            if not _ or not name.strip():
                console.print(f"[red]ignoring malformed header[/red] {item!r} (expected 'Name: value')")
                continue
            merged[name.strip()] = value.strip()
        os.environ["KASHIF_HTTP_HEADERS"] = json.dumps(merged)


# ---------------------------------------------------------------------------
# init / status
# ---------------------------------------------------------------------------


@app.command("init")
def cmd_init(force: bool = typer.Option(False, "--force", help="Overwrite existing config.")) -> None:
    """Create the config, models template and database."""
    config_file, models_file = init_config(force=force)
    init_db()
    console.print(
        Panel.fit(
            f"home:     {home()}\nconfig:   {config_file}\nmodels:   {models_file}\n"
            f"database: {load_config().get('database')}",
            title="kashif initialised",
            border_style="green",
        )
    )


@app.command("status")
def cmd_status() -> None:
    """Show a quick overview of the local state."""
    init_db()
    with session() as db:
        total = db.query(CVE).count()
        listed = db.query(CVE).filter(CVE.status == "listed").count()
        critical = db.query(CVE).filter(CVE.cvss >= 9.0).count()
        kev = db.query(CVE).filter(CVE.kev.is_(True)).count()
        assets = db.query(Asset).count()
        authorized = db.query(Asset).filter(Asset.authorized.is_(True)).count()
        matches = db.query(Match).count()
        all_assets = db.query(Asset).all()
        unverified = [asset for asset in all_assets if not is_verified(asset.meta)]
        blocked = [asset for asset in all_assets if (asset.meta or {}).get("verdict") == "blocked"]

    table = Table(title="Kashif status", show_header=False, box=None)
    table.add_row("CVEs in local feed", str(total))
    table.add_row("  of which listed (has public exploit)", str(listed))
    table.add_row("  critical (CVSS >= 9.0)", str(critical))
    table.add_row("  in CISA KEV", str(kev))
    table.add_row("assets", f"{assets} ({authorized} authorized)")
    if unverified:
        table.add_row(
            "  unverified (never actually seen)",
            f"[yellow]{len(unverified)}[/yellow] ({len(blocked)} blocked by a WAF/challenge)",
        )
    table.add_row("matches", str(matches))
    console.print(table)
    if unverified:
        console.print(
            "[yellow]warning[/yellow] unverified assets produce no findings because Kashif could not read them. "
            "Run [bold]kashif assets ls[/bold] to see the verdict per asset."
        )


# ---------------------------------------------------------------------------
# feed
# ---------------------------------------------------------------------------


@feed_app.command("sync")
def feed_sync(
    months: int = typer.Option(2, "--months", "-m", help="How many monthly reports to pull."),
    repo: str | None = typer.Option(None, "--repo", help="CVE-Watch repo (owner/name)."),
    enrich: bool = typer.Option(True, "--enrich/--no-enrich", help="Fetch EPSS and CISA KEV."),
) -> None:
    """Download the latest CVE-Watch reports and enrich them."""
    with console.status("syncing feed..."):
        stats = sync(months_back=months, repo=repo, enrich=enrich)
    console.print(
        f"[green]ok[/green] records={stats['records']} new={stats['created']} "
        f"updated={stats['updated']} epss={stats['epss']} kev={stats['kev']}"
    )


@feed_app.command("ls")
def feed_ls(
    tier: int | None = typer.Option(None, "--tier", "-t", help="Only this tier (1-3)."),
    status: str = typer.Option("listed", "--status", "-s", help="listed | watch | all."),
    min_cvss: float = typer.Option(0.0, "--min-cvss", help="Minimum CVSS."),
    search: str | None = typer.Option(None, "--search", help="Filter title/affected text."),
    limit: int = typer.Option(25, "--limit", "-n"),
) -> None:
    """List CVEs from the local feed mirror."""
    init_db()
    with session() as db:
        query = db.query(CVE)
        if status != "all":
            query = query.filter(CVE.status == status)
        if tier is not None:
            query = query.filter(CVE.tier == tier)
        if min_cvss:
            query = query.filter(CVE.cvss >= min_cvss)
        if search:
            pattern = f"%{search.lower()}%"
            query = query.filter((CVE.title.ilike(pattern)) | (CVE.affected.ilike(pattern)))
        rows = query.order_by(CVE.added_on.desc(), CVE.cvss.desc()).limit(limit).all()

    table = Table(title=f"CVE feed ({len(rows)} shown)", box=box.SIMPLE_HEAD)
    table.add_column("CVE", style="bold")
    table.add_column("CVSS", justify="right")
    table.add_column("EPSS", justify="right")
    table.add_column("Tier", justify="center")
    table.add_column("KEV", justify="center")
    table.add_column("Title", overflow="fold")
    for row in rows:
        table.add_row(
            row.cve_id,
            f"{row.cvss:.1f}" if row.cvss else "-",
            f"{row.epss * 100:.1f}%" if row.epss else "-",
            str(row.tier) if row.tier else "W",
            "yes" if row.kev else "",
            row.title,
        )
    console.print(table)


@feed_app.command("show")
def feed_show(cve_id: str) -> None:
    """Show full details of one CVE."""
    init_db()
    with session() as db:
        row = db.get(CVE, cve_id.upper())
    if row is None:
        console.print(f"[red]not found[/red] {cve_id}")
        raise typer.Exit(1)
    data = row.to_dict()
    console.print(
        Panel.fit(
            "\n".join(
                [
                    f"[bold]{data['cve_id']}[/bold]  {data['title']}",
                    "",
                    f"CVSS: {data['cvss']}  {data['cvss_vector']}",
                    f"EPSS: {data['epss']}  KEV: {data['kev']}  Tier: {data['tier']}",
                    f"Type: {data['vuln_type']}",
                    f"Auth: {data['authentication']}",
                    f"Added: {data['added_on']}  First exploit: {data['first_exploit']}",
                    "",
                    f"[dim]{data['affected']}[/dim]",
                    "",
                    "Artifacts:",
                    *[f"  - {item}" for item in data["artifacts"]],
                    "",
                    f"Shodan: {data['shodan_query']}",
                    f"URL: {data['cve_url']}",
                ]
            ),
            border_style="cyan",
        )
    )


# ---------------------------------------------------------------------------
# assets
# ---------------------------------------------------------------------------


@assets_app.command("add")
def assets_add(
    value: str = typer.Argument(..., help="domain, URL, IP, CIDR, host or repo."),
    kind: str = typer.Option("web", "--kind", "-k", help="web|api|domain|ip|cidr|host|repo"),
    label: str = typer.Option("", "--label", "-l"),
    tag: list[str] = typer.Option([], "--tag", "-T", help="Repeatable tag."),
    authorized: bool = typer.Option(False, "--authorized", help="Confirm you have written permission."),
) -> None:
    """Add an asset you are authorized to test."""
    if not authorized and load_config()["safety"]["require_authorization"]:
        console.print(
            "[red]refused[/red]: add --authorized only for systems you own or have written permission to test."
        )
        raise typer.Exit(2)
    init_db()
    with session() as db:
        existing = db.query(Asset).filter(Asset.kind == kind, Asset.value == value).one_or_none()
        if existing:
            console.print(f"[yellow]exists[/yellow] #{existing.id} {existing.value}")
            return
        asset = Asset(kind=kind, value=value, label=label, tags=list(tag), authorized=authorized)
        db.add(asset)
        db.commit()
        console.print(f"[green]added[/green] #{asset.id} {kind} {value}")


@assets_app.command("ls")
def assets_ls() -> None:
    """List assets."""
    init_db()
    with session() as db:
        rows = db.query(Asset).order_by(Asset.id).all()
    table = Table(title="Assets", box=box.SIMPLE_HEAD)
    table.add_column("ID", justify="right")
    table.add_column("Kind")
    table.add_column("Value")
    table.add_column("Auth")
    table.add_column("Status")
    table.add_column("Tech")
    table.add_column("Scanned")
    for row in rows:
        tech = ", ".join(
            f"{item['name']}{(' ' + item['version']) if item.get('version') else ''}" for item in (row.tech or [])
        )
        meta = row.meta or {}
        verdict = meta.get("verdict") or ("ok" if meta.get("status") and not meta.get("error") else "-")
        children = meta.get("children") or []
        status = _verdict_label(verdict)
        if children:
            status += f" [dim]+{len(children)} paths[/dim]"
        table.add_row(
            str(row.id),
            row.kind,
            row.value,
            "yes" if row.authorized else "no",
            status,
            tech[:52] or "-",
            row.last_scanned.strftime("%Y-%m-%d %H:%M") if row.last_scanned else "-",
        )
    console.print(table)
    if any(not is_verified(row.meta) for row in rows):
        console.print("[dim]unverified = the asset answered with a challenge, an error or nothing at all[/dim]")


@assets_app.command("rm")
def assets_rm(asset_id: int) -> None:
    """Remove an asset and its matches."""
    init_db()
    with session() as db:
        asset = db.get(Asset, asset_id)
        if asset is None:
            console.print("[red]not found[/red]")
            raise typer.Exit(1)
        db.query(Match).filter(Match.asset_id == asset_id).delete()
        db.delete(asset)
        db.commit()
    console.print(f"[green]removed[/green] #{asset_id}")


def _is_private(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
        return address.is_private or address.is_loopback
    except ValueError:
        pass
    try:
        resolved = socket.gethostbyname(host)
        address = ipaddress.ip_address(resolved)
        return address.is_private or address.is_loopback
    except Exception:  # noqa: BLE001
        return False


def _verdict_label(verdict: str) -> str:
    if verdict == "ok":
        return "[green]ok[/green]"
    if verdict in ("blocked", "auth-required", "forbidden"):
        return f"[yellow]{verdict}[/yellow]"
    if verdict in ("error", "unreachable"):
        return f"[red]{verdict}[/red]"
    return "[dim]-[/dim]"


def _merge_tech(target: list[dict], extra: list[dict], source: str) -> None:
    for item in extra:
        existing = next((row for row in target if row["name"].lower() == item["name"].lower()), None)
        if existing is None:
            target.append({**item, "path": source})
            continue
        if item.get("version") and not existing.get("version"):
            existing["version"] = item["version"]
            existing["evidence"] = item.get("evidence", "")


@assets_app.command("scan")
def assets_scan(
    asset_id: int | None = typer.Argument(None),
    all_assets: bool = typer.Option(False, "--all", help="Scan every authorized asset."),
    discover: bool | None = typer.Option(
        None, "--discover/--no-discover", help="Follow robots.txt and sitemaps to find child paths."
    ),
) -> None:
    """Fingerprint assets (read-only GET requests)."""
    init_db()
    cfg = load_config()
    scan_cfg = cfg.get("scan", {})
    if discover is None:
        discover = bool(scan_cfg.get("discover_paths", True))
    with session() as db:
        if all_assets:
            assets = db.query(Asset).filter(Asset.authorized.is_(True)).all()
        elif asset_id is not None:
            asset = db.get(Asset, asset_id)
            assets = [asset] if asset else []
        else:
            console.print("[red]give an asset id or --all[/red]")
            raise typer.Exit(1)

        if not assets:
            console.print("[yellow]no authorized assets to scan[/yellow]")
            return

        cves = [
            {"cve_id": row.cve_id, "shodan_query": row.shodan_query}
            for row in db.query(CVE).filter(CVE.shodan_query != "").all()
        ]
        signatures = [sig for cve in cves for sig in signatures_from_cve(cve)]
        console.print(f"[dim]{len(signatures)} detection signatures derived from the feed[/dim]")

        blocked = 0
        for asset in assets:
            if not asset.authorized:
                console.print(f"[yellow]skip[/yellow] #{asset.id} not authorized")
                continue
            host = asset.value.split("://")[-1].split("/")[0].split(":")[0]
            if _is_private(host) and not cfg["safety"]["allow_private_targets"]:
                console.print(
                    f"[yellow]skip[/yellow] #{asset.id} {host} is private. "
                    "Set safety.allow_private_targets: true in config.yaml to allow lab targets."
                )
                continue
            with console.status(f"fingerprinting {asset.value}..."):
                result = fingerprint(
                    asset.value,
                    signatures=signatures,
                    probe_plugins=bool(scan_cfg.get("plugin_probes", True)),
                    probe_metadata=bool(scan_cfg.get("metadata_probes", True)),
                )
            tech: list[dict] = list(result["tech"])
            children: list[dict] = []
            notes: list[str] = []

            if discover and result["verdict"] == VERDICT_OK and asset.kind == "web":
                with console.status(f"discovering paths on {asset.value}..."):
                    try:
                        found = discover_paths(
                            _client(cfg), result.get("final_url") or asset.value, scan_cfg.get("max_child_paths", 20)
                        )
                    except Exception as exc:  # noqa: BLE001
                        found = {"paths": [], "notes": [f"discovery failed: {exc}"]}
                    notes = found["notes"]
                    base = (result.get("final_url") or asset.value).rstrip("/")
                    paths = found["paths"]
                    workers = max(1, int(scan_cfg.get("parallel", 4)))
                    if len(paths) > 1 and workers > 1:
                        with ThreadPoolExecutor(max_workers=min(workers, len(paths))) as pool:
                            scanned = list(
                                pool.map(
                                    lambda path, base=base: fingerprint(
                                        f"{base}/{path.lstrip('/')}",
                                        signatures=signatures,
                                        probe_plugins=bool(scan_cfg.get("plugin_probes", True)),
                                        probe_metadata=bool(scan_cfg.get("metadata_probes", True)),
                                    ),
                                    paths,
                                )
                            )
                    else:
                        scanned = [
                            fingerprint(
                                f"{base}/{path.lstrip('/')}",
                                signatures=signatures,
                                probe_plugins=bool(scan_cfg.get("plugin_probes", True)),
                                probe_metadata=bool(scan_cfg.get("metadata_probes", True)),
                            )
                            for path in paths
                        ]
                    for path, child in zip(paths, scanned, strict=True):
                        children.append(
                            {
                                "path": path,
                                "verdict": child["verdict"],
                                "title": child["title"],
                                "tech": [f"{i['name']} {i.get('version') or ''}".strip() for i in child["tech"]],
                            }
                        )
                        if child["verdict"] == VERDICT_OK:
                            _merge_tech(tech, child["tech"], path)

            asset.tech = tech
            asset.meta = {
                "status": result.get("status"),
                "verdict": result.get("verdict"),
                "verdict_reason": result.get("verdict_reason"),
                "title": result.get("title"),
                "server": result.get("server"),
                "final_url": result.get("final_url"),
                "error": result.get("error"),
                "metadata": result.get("metadata", []),
                "children": children,
                "discovery": notes,
            }
            asset.last_scanned = utcnow()
            db.commit()

            names = (
                ", ".join(f"{item['name']}{(' ' + item['version']) if item.get('version') else ''}" for item in tech)
                or "nothing detected"
            )
            console.print(
                f"[green]#{asset.id}[/green] {asset.value} -> {names} ({_verdict_label(result['verdict'] or 'ok')})"
            )
            if result["verdict"] != VERDICT_OK:
                blocked += 1
                console.print(f"   [yellow]not seen:[/yellow] {result['verdict_reason']}")
                console.print("   [dim]no findings will be reported for this asset until it is readable[/dim]")
            if children:
                detected = [child for child in children if child["verdict"] == VERDICT_OK]
                console.print(f"   [dim]{len(children)} child paths scanned, {len(detected)} readable[/dim]")
                for child in detected:
                    if child["tech"]:
                        console.print(f"   [dim]{child['path']} -> {', '.join(child['tech'])}[/dim]")

        if blocked:
            console.print(
                f"[yellow]warning[/yellow] {blocked} asset(s) were not readable. "
                "If a WAF blocks the scanner, allowlist its IP or scan from inside the network."
            )


@assets_app.command("posture")
def assets_posture(
    asset_id: int | None = typer.Argument(None),
    all_assets: bool = typer.Option(False, "--all", help="Check every authorized asset."),
) -> None:
    """Check security headers, TLS, exposed files and leaked contacts (read-only)."""
    init_db()
    cfg = load_config()
    posture_cfg = cfg.get("posture", {})
    with session() as db:
        if all_assets:
            assets = db.query(Asset).filter(Asset.authorized.is_(True)).all()
        elif asset_id is not None:
            asset = db.get(Asset, asset_id)
            assets = [asset] if asset else []
        else:
            console.print("[red]give an asset id or --all[/red]")
            raise typer.Exit(1)
        if not assets:
            console.print("[yellow]no authorized assets to check[/yellow]")
            return

        client = _client(cfg)
        for asset in assets:
            with console.status(f"checking posture of {asset.value}..."):
                report = posture_for(
                    client,
                    asset.value,
                    exposure_probes=bool(posture_cfg.get("exposure_probes", True)),
                    check_tls=bool(posture_cfg.get("tls", True)),
                    max_probes=int(posture_cfg.get("max_probes", 8)),
                )
            meta = dict(asset.meta or {})
            meta["posture"] = report
            asset.meta = meta
            db.commit()
            _print_posture(asset.id, report)


def _print_posture(asset_id: int, report: dict) -> None:
    console.print(f"\n[bold]#{asset_id}[/bold] {report['url']} ({_verdict_label(report['verdict'] or '-')})")
    if report["verdict"] != VERDICT_OK:
        console.print(f"  [yellow]{report['reason']}[/yellow] — posture cannot be judged on a page we cannot read")
        return
    table = Table(box=box.SIMPLE_HEAD, show_header=True)
    table.add_column("Check")
    table.add_column("Result")
    for name, value in report["headers"].items():
        table.add_row(name, f"[green]set[/green] [dim]{value[:60]}[/dim]")
    for name in report["missing"]:
        table.add_row(name, "[yellow]missing[/yellow]")
    tls = report.get("tls") or {}
    if tls.get("ok"):
        color = "green" if tls["days_left"] > 21 else "yellow"
        table.add_row(
            "TLS",
            f"[green]{tls['protocol']}[/green] {tls['issuer']} expires in [{color}]{tls['days_left']}d[/{color}]",
        )
    elif tls.get("error"):
        table.add_row("TLS", f"[red]{tls['error']}[/red]")
    table.add_row(
        "security.txt", "[green]present[/green]" if report.get("security_txt") else "[yellow]missing[/yellow]"
    )
    for item in report["exposures"]:
        table.add_row(f"exposed {item['path']}", f"[red]{item['description']}[/red]")
    if report["emails"]:
        table.add_row("published emails", f"[yellow]{', '.join(report['emails'][:5])}[/yellow]")
    console.print(table)


def _client(cfg: dict) -> Any:
    """HTTP client for scan/posture requests (Chromium when --browser is set)."""
    return make_client(cfg)


def exposure_base(asset: Any) -> str:
    """Where the CMS actually lives (WordPress is often installed under a sub-path)."""
    for item in asset.tech or []:
        path = str(item.get("path") or "/")
        if str(item.get("name", "")).lower().startswith("wordpress") and path != "/":
            return asset.value.rstrip("/") + "/" + path.strip("/") + "/"
    return asset.value


def observe_exposure(base_url: str, cfg: dict) -> dict[str, Any]:
    """Read the live site for the surfaces a stored vulnerability would need."""
    client = _client(cfg)
    try:
        context = gather_exposure(client, base_url)
    finally:
        closer = getattr(client, "close", None)
        if callable(closer):
            with contextlib.suppress(Exception):
                closer()
    partial = context.get("home_status") is not None and (
        context.get("home_status") in {403, 503}
        or context.get("comments_open") is None
        or context.get("carousel") is None
    )
    if partial and not (cfg.get("http") or {}).get("browser"):
        retry_cfg = dict(cfg)
        retry_cfg["http"] = {**(cfg.get("http") or {}), "browser": True}
        browser_client = _client(retry_cfg)
        try:
            with contextlib.suppress(Exception):
                retried = gather_exposure(browser_client, base_url)
                if retried.get("home_status") and retried["home_status"] < 400:
                    context = retried
        finally:
            with contextlib.suppress(Exception):
                browser_client.close()
    return context


# ---------------------------------------------------------------------------
# match
# ---------------------------------------------------------------------------


@match_app.command("run")
def match_run(
    min_cvss: float = typer.Option(8.0, "--min-cvss"),
    asset_id: int | None = typer.Option(None, "--asset"),
) -> None:
    """Match feed CVEs to your assets and store the results."""
    init_db()
    skipped: list[dict] = []
    results = match_all(min_cvss=min_cvss, asset_id=asset_id, skipped=skipped)
    console.print(f"[green]ok[/green] {len(results)} matches")
    for item in skipped:
        console.print(
            f"  [yellow]skipped[/yellow] asset #{item['asset_id']} {item['value']}: "
            f"{item['verdict']} ({item['reason']})"
        )
    if skipped:
        console.print(
            "[yellow]warning[/yellow] skipped assets were never readable, so their absence from the results "
            "does not mean they are clean."
        )
    for item in sorted(results, key=lambda r: -r["confidence"]):
        console.print(f"  {item['cve_id']} -> asset #{item['asset_id']} ({item['confidence']:.2f}) {item['reason']}")


@match_app.command("ls")
def match_ls(min_confidence: float = typer.Option(0.0, "--min-confidence")) -> None:
    """List stored matches."""
    init_db()
    with session() as db:
        rows = (
            db.query(Match, CVE, Asset)
            .join(CVE, Match.cve_id == CVE.cve_id)
            .join(Asset, Match.asset_id == Asset.id)
            .filter(Match.confidence >= min_confidence)
            .order_by(Match.confidence.desc())
            .all()
        )
    table = Table(title="Matches", box=box.SIMPLE_HEAD)
    table.add_column("CVE", no_wrap=True)
    table.add_column("Asset", no_wrap=True)
    table.add_column("CVSS", justify="right")
    table.add_column("Conf", justify="right")
    table.add_column("Reason", overflow="fold")
    for match, cve, asset in rows:
        table.add_row(
            match.cve_id,
            f"#{asset.id} {asset.value}",
            f"{cve.cvss:.1f}" if cve.cvss else "-",
            f"{match.confidence:.2f}",
            match.reason,
        )
    console.print(table)


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


@app.command("report")
def cmd_report(
    output: str | None = typer.Option(None, "--output", "-o", help="Write to this file instead of stdout."),
    fmt: str = typer.Option("md", "--format", "-f", help="md | json."),
    min_confidence: float = typer.Option(0.0, "--min-confidence"),
    asset_id: int | None = typer.Option(None, "--asset"),
) -> None:
    """Export stored matches as a Markdown or JSON report for your team."""
    init_db()
    report = collect_report(min_confidence=min_confidence, asset_id=asset_id)
    if fmt not in {"md", "json"}:
        console.print("[red]--format expects md or json[/red]")
        raise typer.Exit(2)
    body = to_markdown(report) if fmt == "md" else json.dumps(report, indent=2, ensure_ascii=False)
    if output:
        Path(output).write_text(body + "\n", encoding="utf-8")
        console.print(f"[green]ok[/green] {report['totals']['findings']} findings -> {output}")
    else:
        console.print(body)


# ---------------------------------------------------------------------------
# models
# ---------------------------------------------------------------------------


@models_app.command("ls")
def models_ls() -> None:
    """List configured providers."""
    table = Table(title=f"Providers ({models_path()})", box=box.SIMPLE_HEAD)
    for column in ("name", "type", "base_url", "models", "keys"):
        table.add_column(column)
    for row in list_providers():
        table.add_row(row["name"], row["type"], row["base_url"], row["models"] or "-", row["keys"])
    console.print(table)


@models_app.command("add")
def models_add(
    name: str,
    base_url: str = typer.Option(..., "--base-url"),
    api_key: str | None = typer.Option(None, "--api-key"),
    model: list[str] = typer.Option([], "--model", "-m", help="Repeatable model id."),
    kind: str = typer.Option("openai", "--type", help="openai|anthropic|gemini|ollama"),
) -> None:
    """Add a provider - works with any OpenAI-compatible API, known or not."""
    add_provider(name, base_url, api_key=api_key, models=list(model), kind=kind)
    console.print(f"[green]saved[/green] {name} -> {base_url}")


@models_app.command("test")
def models_test(
    provider: str | None = typer.Option(None, "--provider"),
    role: str | None = typer.Option(None, "--role"),
) -> None:
    """Send a tiny prompt to verify a provider or a role chain."""
    try:
        result = test_provider(provider=provider, role=role)
    except LLMError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    console.print(f"[green]ok[/green] {result['provider']}/{result['model']} -> {result['text']!r}")
    if result.get("attempts"):
        console.print(f"[dim]failed before: {result['attempts']}[/dim]")


@app.command("ask")
def cmd_ask(
    prompt: str,
    role: str = typer.Option("analyst", "--role"),
) -> None:
    """Send a prompt to the configured model chain (connectivity check)."""
    try:
        result = chat([{"role": "user", "content": prompt}], role=role)
    except LLMError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    console.print(result.text)
    console.print(f"[dim]{result.provider}/{result.model}[/dim]")


# ---------------------------------------------------------------------------
# check (OSV), poc, triage
# ---------------------------------------------------------------------------


@app.command("check")
def cmd_check(
    asset_id: int | None = typer.Argument(None),
    all_assets: bool = typer.Option(False, "--all", help="Check every scanned asset."),
    min_severity: str = typer.Option("low", "--min-severity", help="low|medium|high|critical"),
    verify: bool = typer.Option(
        True,
        "--verify/--no-verify",
        help="Observe exploit prerequisites (comments, forums, carousel) on the live site.",
    ),
    browser: bool = typer.Option(False, "--browser", help="Use Chromium for the prerequisite checks."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON instead of a table."),
) -> None:
    """Look up known vulnerabilities for every detected technology and version (OSV.dev)."""
    init_db()
    cfg = load_config()
    if browser:
        cfg.setdefault("http", {})["browser"] = True
    threshold = SEVERITY_ORDER.get(min_severity.lower())
    if threshold is None:
        console.print("[red]--min-severity expects low, medium, high or critical[/red]")
        raise typer.Exit(2)

    results: dict[int, list[dict]] = {}
    with session() as db:
        if all_assets:
            assets = [asset for asset in db.query(Asset).all() if asset.tech]
        elif asset_id is not None:
            asset = db.get(Asset, asset_id)
            assets = [asset] if asset else []
        else:
            console.print("[red]give an asset id or --all[/red]")
            raise typer.Exit(1)
        if not assets:
            console.print("[yellow]no scanned assets to check (run `kashif assets scan` first)[/yellow]")
            return

        for asset in assets:
            tech = [item for item in (asset.tech or []) if item.get("version")]
            findings: list[dict] = []
            if tech:
                with (
                    console.status(f"checking {len(tech)} technologies of {asset.value} against OSV..."),
                    ThreadPoolExecutor(max_workers=min(6, len(tech))) as pool,
                ):
                    for rows in pool.map(check_tech, tech):
                        findings.extend(rows)
            findings = [row for row in findings if SEVERITY_ORDER.get(row["severity"], 0) >= threshold]
            findings.sort(key=lambda row: (-SEVERITY_ORDER.get(row["severity"], 0), row["product"]))
            if findings and verify:
                context = observe_exposure(exposure_base(asset), cfg)
                for row in findings:
                    row["exposure"] = assess(row.get("summary", ""), row.get("details", ""), context)
            meta = dict(asset.meta or {})
            meta["osv"] = findings
            if findings and verify:
                meta["exposure_context"] = context
            asset.meta = meta
            db.commit()
            results[asset.id] = findings

    if as_json:
        typer.echo(json.dumps({"assets": {str(k): v for k, v in results.items()}}, indent=2, ensure_ascii=False))
        return

    for current_id, findings in results.items():
        if not findings:
            console.print(f"[green]#{current_id}[/green] no known vulnerabilities for the detected versions")
            continue
        table = Table(title=f"#{current_id} — {len(findings)} known vulnerabilities", box=box.SIMPLE_HEAD, pad_edge=False)
        table.add_column("Sev", no_wrap=True)
        table.add_column("Score", justify="right", no_wrap=True)
        table.add_column("Product", no_wrap=True)
        table.add_column("Version", no_wrap=True)
        table.add_column("Fixed in", no_wrap=True)
        table.add_column("CVE", no_wrap=True)
        table.add_column("Exposure", no_wrap=True)
        for row in findings[:40]:
            color = {"critical": "red", "high": "red", "medium": "yellow"}.get(row["severity"], "dim")
            exposure = (row.get("exposure") or {}).get("status", "-")
            exposure_color = {"likely": "red", "unlikely": "dim", "unknown": "yellow"}.get(exposure, "dim")
            table.add_row(
                f"[{color}]{row['severity']}[/{color}]",
                f"{row['score']}" if row["score"] is not None else "-",
                row["product"],
                row["version"],
                row["fixed_in"] or "-",
                row["cve"] or row["id"],
                f"[{exposure_color}]{exposure}[/{exposure_color}]",
            )
        console.print(table)
        for row in findings[:40]:
            cve = row["cve"] or row["id"]
            summary = row.get("summary") or ""
            console.print(f"[bold]{cve}[/bold] [dim]{summary[:110]}[/dim]")
            reason = (row.get("exposure") or {}).get("reason")
            if reason:
                console.print(f"    [dim]→ {reason}[/dim]")
        if len(findings) > 40:
            console.print(f"[dim]... and {len(findings) - 40} more (use --json)[/dim]")


@app.command("poc")
def cmd_poc(
    cve_id: str | None = typer.Argument(None, help="CVE id, e.g. CVE-2026-142748"),
    asset_id: int | None = typer.Option(None, "--asset", help="Show PoCs for every match of this asset."),
    working_only: bool = typer.Option(False, "--working", help="Only artifacts marked working."),
) -> None:
    """Show the public PoCs and Nuclei templates recorded for a CVE."""
    init_db()
    with session() as db:
        if asset_id is not None:
            matches = db.query(Match).filter(Match.asset_id == asset_id).all()
            cve_ids = [match.cve_id for match in matches]
            rows = db.query(CVE).filter(CVE.cve_id.in_(cve_ids)).all() if cve_ids else []
            if not rows:
                console.print("[yellow]no matches stored for this asset (run `kashif match run`)[/yellow]")
                return
        elif cve_id:
            row = db.get(CVE, cve_id.upper())
            if row is None:
                console.print(f"[red]{cve_id} is not in the local feed[/red] (try `kashif feed show {cve_id}`)")
                raise typer.Exit(1)
            rows = [row]
        else:
            console.print("[red]give a CVE id or --asset N[/red]")
            raise typer.Exit(1)

        for row in rows:
            artifacts = parse_artifacts(row.artifacts)
            if working_only:
                artifacts = [item for item in artifacts if item["working"]]
            console.print(
                f"\n[bold]{row.cve_id}[/bold] · CVSS {row.cvss or '-'} · "
                f"EPSS {(row.epss or 0) * 100:.1f}% · {'[red]KEV[/red]' if row.kev else 'not KEV'}"
            )
            console.print(f"[dim]{row.title}[/dim]")
            if not artifacts:
                console.print("  [yellow]no public artifact recorded[/yellow]")
                continue
            table = Table(box=box.SIMPLE_HEAD, show_header=True)
            for column in ("Kind", "Date", "Working", "URL"):
                table.add_column(column)
            for item in artifacts:
                table.add_row(
                    item["kind"],
                    item["date"] or "-",
                    "[green]yes[/green]" if item["working"] else "-",
                    item["url"],
                )
            console.print(table)


@app.command("triage")
def cmd_triage(
    cve_id: str = typer.Argument(..., help="CVE id to triage"),
    asset_id: int = typer.Option(..., "--asset", help="Asset the CVE would hit"),
    role: str = typer.Option("triage", "--role", help="Model chain from models.yaml"),
) -> None:
    """Ask the configured model whether a CVE is usable against a specific asset."""
    init_db()
    with session() as db:
        cve = db.get(CVE, cve_id.upper())
        asset = db.get(Asset, asset_id)
        if cve is None:
            console.print(f"[red]{cve_id} is not in the local feed[/red]")
            raise typer.Exit(1)
        if asset is None:
            console.print(f"[red]asset #{asset_id} does not exist[/red]")
            raise typer.Exit(1)
        artifacts = parse_artifacts(cve.artifacts)
        messages = build_messages(cve, asset, artifacts)

    try:
        result = chat(messages, role=role)
    except LLMError as exc:
        console.print(f"[red]{exc}[/red]")
        console.print("[dim]configure a model with `kashif models add ...` or `kashif ask 'hi'` to test[/dim]")
        raise typer.Exit(1) from exc

    verdict = parse_verdict(result.text)
    color = {"likely": "red", "unlikely": "green", "unknown": "yellow"}.get(verdict.get("verdict"), "yellow")
    console.print(
        f"\n[{color}]{verdict.get('verdict', 'unknown')}[/{color}] "
        f"(confidence {verdict.get('confidence', 0)}) · {result.provider}/{result.model}"
    )
    console.print(verdict.get("why", ""))
    for item in verdict.get("preconditions", []) or []:
        console.print(f"  - precondition: {item}")
    if verdict.get("safe_check"):
        console.print(f"  - safe check: {verdict['safe_check']}")
    if verdict.get("next_step"):
        console.print(f"  - next step: {verdict['next_step']}")


if __name__ == "__main__":
    app()
