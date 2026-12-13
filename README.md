<p align="center">
  <img src="assets/brand/banner.png" alt="Kashif" width="860">
</p>

<p align="center">
  <a href="https://github.com/abodjmal2004/kashif/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/abodjmal2004/kashif/ci.yml?branch=main&label=CI&color=22d3ee"></a>
  <a href="https://github.com/abodjmal2004/kashif/blob/main/LICENSE"><img alt="License" src="https://img.shields.io/badge/license-AGPL--3.0-22d3ee"></a>
  <a href="https://www.python.org"><img alt="Python" src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3b82f6"></a>
  <a href="https://github.com/abodjmal2004/kashif/releases"><img alt="Release" src="https://img.shields.io/badge/release-v0.1.0-f59e0b"></a>
  <a href="https://pypi.org/project/kashif-cve/"><img alt="PyPI" src="https://img.shields.io/pypi/v/kashif-cve?color=22d3ee"></a>
  <a href="https://github.com/abodjmal2004/kashif/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/abodjmal2004/kashif?style=social"></a>
</p>

<h3 align="center">Find out which new CVEs can actually hit you.</h3>

<p align="center">
Kashif mirrors every new public exploit disclosure, matches it against <b>your</b> assets,<br>
scores the proof-of-concept with an LLM, and only then validates it — inside a sandbox.
</p>

<p align="center">
  <img src="assets/brand/terminal-demo.svg" alt="Kashif terminal demo" width="860">
</p>

---

## Why Kashif

Every scanner answers "is my app vulnerable to something?". Kashif answers the question you
actually ask at 9am: **"a new exploit just went public — does it affect anything I own?"**

| | Classic scanners | Agentic pentesters | **Kashif** |
|---|---|---|---|
| Starting point | a CVE list or a crawler | a target | **today's new public exploits** |
| Noise | high (version guesses) | medium | **filtered by AI PoC triage** |
| Output | "maybe vulnerable" | a PoC | **"this affects you — here is the evidence"** |
| Cost | low | high (long agent runs) | **low: only relevant CVEs get executed** |
| Model choice | n/a | usually one provider | **any provider, any key, any role** |

Kashif is not a replacement for agentic pentesters — it is the **triage layer in front of them**.
It decides what deserves a deep, expensive run.

## How it works

<p align="center">
  <img src="assets/architecture.png" alt="Architecture" width="900">
</p>

1. **Feed** — mirrors the monthly [CVE-Watch](https://github.com/3a7/CVE-Watch) reports (raw
   markdown from GitHub, no scraping) and parses every entry: CVSS, tier, artifacts, affected
   products and version ranges.
2. **Enrich** — EPSS probability and CISA KEV membership for every CVE.
3. **Fingerprint** — read-only HTTP probing of your assets. Detection signatures are generated
   **automatically from the feed's own Shodan queries**, so new products are covered the day
   they are listed. Every response is classified (`ok`, `blocked`, `auth-required`, `error`,
   `unreachable`), and well-known metadata files are probed to recover the exact version.
4. **Discover** — `robots.txt` and sitemaps are followed to find child paths, because the
   interesting stack is rarely at `/` (a WordPress install under `/articles/`, an admin panel
   under `/invite/`).
5. **Match** — product tokens plus parsed version ranges decide whether a CVE can affect an
   asset, with a confidence score. Assets that were blocked or unreachable are **skipped and
   reported**, never counted as clean.
6. **Posture** — `kashif assets posture` checks security headers, TLS, exposed metadata files
   and published email addresses.
7. *(Phase 2)* **Triage** — an LLM reads the PoC repository and scores it: real, working, or a
   stub; then compiles it into a safe, non-destructive probe.
8. *(Phase 3)* **Validate** — probes run inside an isolated Docker sandbox behind a scope guard.

## Install

```bash
# from source
git clone https://github.com/abodjmal2004/kashif && cd kashif
uv venv && uv pip install -e .

# or with pipx
pipx install kashif-cve
```

## Quick start

```bash
kashif init                       # config + models.yaml + database in ~/.kashif
kashif feed sync                  # last 2 months of CVE-Watch + EPSS + KEV
kashif feed ls --tier 1           # what the maintainers vetted today

kashif assets add https://staging.example.com --authorized --tag staging
kashif assets scan --all          # fingerprint + path discovery (read-only GETs)
kashif assets posture --all       # headers, TLS, exposed files, leaked emails
kashif match run                  # which of today's CVEs can hit my assets
kashif check --all                # known CVEs for every detected version (OSV.dev)
kashif poc --asset 1              # public PoCs / Nuclei templates for those CVEs
kashif triage CVE-2026-142748 --asset 1   # is it usable here? (your LLM)
kashif report -o report.md        # hand this to a client or your manager
```

```
CVE-2026-142640 -> asset #1 (0.90) firebox 3.1.10 inside affected range
```

When a WAF answers instead of the site, Kashif says so instead of reporting a clean result:

```
#1 https://www.example.com -> nothing detected (blocked)
   not seen: HTTP 403, cf-mitigated: challenge
   no findings will be reported for this asset until it is readable
warning 1 asset(s) were not readable. If a WAF blocks the scanner, allowlist its
IP or scan from inside the network.
```

## From version to vulnerability

Fingerprinting a site is not the goal; knowing what is actually broken on it is.

**`kashif check`** takes every detected technology *and its exact version* and asks
[OSV.dev](https://osv.dev) for advisories — including the full WordPress plugin and
theme history, not just the last two monthly reports. Ranges are filtered locally, so
"Elementor 3.5.0" reports the CVEs that really apply and "Elementor 3.21.4" does not.

```bash
kashif check --all
kashif check 1 --min-severity high --json
kashif check 1 --no-verify        # version matching only, no live prerequisite checks
```

**A version match is not a finding.** `check` reads the live site once (a post page,
the registration page and the usual forum paths) and labels every advisory:

| Verdict | Meaning |
|---|---|
| `likely` | the surface the CVE needs is reachable (comment form, forum, carousel) |
| `unlikely` | a prerequisite is missing — bbPress returns 404, comments are closed, no carousel is rendered |
| `unknown` | the site blocked the check; WAF pages are never read as "present" |

Two real Kadence advisories on a live site came back `unlikely` for exactly this
reason: the carousel XSS needs visitor markup rendered as a carousel, and the bbPress
template XSS needs bbPress installed. Both are worth patching; neither was exploitable
there. If the prerequisite pages answer 403/503, the check is retried through Chromium.

**WordPress is enumerated, not guessed.** Slugs come from `/wp-content/plugins/<slug>/`
and `/wp-content/themes/<slug>/` in the page, and versions from each plugin's
`readme.txt` (`Stable tag`) or the theme's `style.css`. Core version, theme version and
plugin versions all end up in `check` and in the report.

**`kashif poc`** surfaces the public artifacts the feed already records for a CVE —
Nuclei templates and standalone PoCs, with dates and a `working` flag — so you know
whether an exploit exists before you spend an afternoon reading the advisory.

```bash
kashif poc CVE-2026-142748
kashif poc --asset 1 --working
```

**`kashif triage`** sends the CVE, the public artifacts and your asset's detected
versions to your configured model and asks for a verdict: likely / unlikely, the
preconditions, and a *read-only* check that confirms exposure without exploiting
anything. Any OpenAI-compatible or Anthropic/Gemini/Ollama model works.

```bash
kashif triage CVE-2026-142748 --asset 1
```

Kashif still never sends an exploit payload. It tells you where the risk is and how to
confirm it safely; the decision to act stays with you.

## Reports

Matching is only half the job; someone has to read the result. `kashif report` turns
the match table into a single document grouped by asset, with severity bands
(critical ≥ 9.0, high ≥ 7.0, medium ≥ 4.0, low), EPSS %, KEV flag and a warning
banner for targets you never marked `--authorized`.

```bash
kashif report                          # markdown to stdout
kashif report -o report.md             # save it
kashif report --format json -o r.json  # same data for dashboards/CI
kashif report --min-confidence 0.7     # drop weak guesses
kashif report --asset 3                # one asset only
```

```markdown
# Kashif report

Generated 2026-12-12T07:08:25+00:00 · confidence ≥ 0.00

## shop.example.com (web, authorized)

| CVE | Title | Severity | CVSS | EPSS | KEV | Confidence |
|---|---|---|---:|---:|---|---:|
| [CVE-2026-0001](https://mra7.dev/cve-watch/cve/CVE-2026-0001) | RCE in a plugin | critical | 9.8 | 42.0% | yes | 0.90 |
```

The module is importable too, so you can drop it inside your own pipeline:

```python
from kashif.report import collect, to_markdown

print(to_markdown(collect(min_confidence=0.6)))
```

## Sites behind a WAF

A plain HTTP client gets a 403 from Cloudflare even with a valid `cf_clearance`
cookie: the challenge is tied to the browser's TLS fingerprint. `--browser`
sends every scan request through Chromium instead, so the JavaScript challenge
is solved like a visitor would solve it:

```bash
pip install 'kashif-cve[browser]' && playwright install chromium
kashif --browser assets scan --all
kashif --browser assets posture --all
```

For a scanner that is allowlisted, or a site that just wants a known identity:

```bash
kashif --user-agent "Kashif/0.3 (+https://github.com/abodjmal2004/kashif)" assets scan 1
kashif -H "X-Scanner-Token: ..." --cookie "session=..." assets scan 1
```

The same values live in `config.yaml` under `http.user_agent`, `http.cookie`,
`http.headers` and `http.browser`.

## Screenshots

<p align="center">
  <img src="assets/screenshots/feed-ls.svg" alt="kashif feed ls" width="880"><br>
  <em>What landed today, ranked by exploit credibility</em>
</p>

<p align="center">
  <img src="assets/screenshots/match-ls.svg" alt="kashif match ls" width="880"><br>
  <em>Only CVEs that can actually affect your assets, with a confidence score</em>
</p>

<p align="center">
  <img src="assets/screenshots/assets.svg" alt="kashif assets ls" width="880"><br>
  <em>Per-asset verdict: a blocked asset is marked <code>blocked</code>, never counted as clean</em>
</p>

<p align="center">
  <img src="assets/screenshots/posture.svg" alt="kashif assets posture" width="880"><br>
  <em>Security headers, TLS, exposed files and published emails</em>
</p>

## Commands

| Command | What it does |
|---|---|
| `kashif init` | create config, models template and database |
| `kashif status` | counters for feed, assets and matches |
| `kashif feed sync [-m N]` | download + parse + enrich N monthly reports |
| `kashif feed ls [--tier 1] [--status watch] [--search X]` | browse the feed |
| `kashif feed show CVE-...` | full record for one CVE |
| `kashif assets add VALUE --authorized` | add an authorized target |
| `kashif assets scan [ID] --all [--discover/--no-discover]` | fingerprint, discover paths, recover versions |
| `kashif assets posture [ID] --all` | security headers, TLS, exposed files, published emails |
| `kashif match run` / `kashif match ls` | match and inspect results |
| `kashif check [ID] [--all] [--min-severity X] [--json] [--no-verify]` | known CVEs for the detected versions (OSV.dev), each labelled with an exposure verdict |
| `kashif poc CVE-... / --asset N [--working]` | public PoCs and Nuclei templates |
| `kashif triage CVE-... --asset N` | LLM verdict: usable here or not, and a safe check |
| `kashif report [-o FILE] [--format md\|json] [--min-confidence N] [--asset ID]` | export findings grouped by asset |
| `kashif models ls` / `add` / `test` | manage LLM providers |
| `kashif ask "..."` | smoke-test your model chain |

## Models: no vendor lock-in

`~/.kashif/models.yaml` maps **providers → keys → models**, and **roles → ordered chains**.
Any OpenAI-compatible endpoint works, including ones Kashif has never heard of:

```bash
kashif models add mylab --base-url https://llm.internal/v1 --api-key env:LAB_KEY --model my-model
```

- multiple keys per provider, rotated round-robin
- automatic failover down the role chain (`triage` → `fallback`)
- native adapters for `openai`, `anthropic`, `gemini`, `ollama`
- keys can be literal or `env:VAR_NAME`

```yaml
providers:
  anthropic: { type: anthropic, base_url: https://api.anthropic.com,
               keys: [env:ANTHROPIC_API_KEY], models: [claude-opus-5-5] }
  deepseek:  { type: openai, base_url: https://api.deepseek.com/v1,
               keys: [env:DEEPSEEK_API_KEY], models: [deepseek-v4-pro] }
roles:
  triage:   [deepseek/deepseek-v4-pro]
  analyst:  [anthropic/claude-opus-5-5]
  fallback: [ollama/qwen3-coder]
```

## Safety model

> **Authorized testing only.** Kashif sends real requests to real systems. Only point it at
> assets you own or have explicit, written permission to test.

- `assets add` refuses targets without `--authorized`
- private and loopback targets are skipped unless `safety.allow_private_targets: true`
- phase 1 only issues read-only `GET` requests
- destructive payloads are disabled by default and will stay opt-in
- every action is recorded in the `runs` table

Read [SAFETY.md](SAFETY.md) before your first scan.

## Project layout

```
kashif/
  cli.py                   command line
  config.py                ~/.kashif/config.yaml + models.yaml
  db.py                    SQLAlchemy models (cves, assets, matches, runs)
  feed/parse.py            CVE-Watch markdown parser, product/version extraction
  feed/source.py           GitHub raw fetch
  feed/enrich.py           EPSS, CISA KEV, NVD
  assets/fingerprint.py    HTTP fingerprinting + feed-derived signatures
  match/matcher.py         version ranges + product tokens -> matches
  llm/client.py            multi-provider client with rotation and failover
assets/brand/              logo, banner, animated demo, build scripts
```

## Roadmap

- [x] **Phase 1** — feed mirror, enrichment, asset inventory, fingerprinting, matching
- [ ] **Phase 2** — LLM PoC triage and safe probe compilation
- [ ] **Phase 3** — sandbox executor with scope guard
- [ ] **Phase 4** — reports (HTML/JSON/SARIF) and dashboard
- [ ] **Phase 5** — Python SDK, MCP server, PyPI release

## Contributing

Contributions are very welcome — new fingerprint sources, parsers, LLM adapters, docs and
tests. Start with [CONTRIBUTING.md](CONTRIBUTING.md), look for issues labelled
`good first issue`, and read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Found a security problem in Kashif itself? Please follow [SECURITY.md](SECURITY.md) instead of
opening a public issue.

## License

[AGPL-3.0-or-later](LICENSE). If you run a modified Kashif as a network service, you must
publish your changes. Commercial licensing is available for embedding Kashif in closed
products.

<p align="center"><sub>Kashif — كاشف — the one that reveals.</sub></p>
