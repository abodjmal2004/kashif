# Rasd (رصد)

**AI-assisted, exploit-aware vulnerability validation engine.**

Rasd answers one question every morning: *a new public exploit just dropped — does it affect anything I own?*

Instead of starting from "give me an app and I'll hunt for bugs", Rasd starts from the
**newest public exploit disclosures**, matches them against **your** asset inventory,
triage-scores the proof-of-concept quality with an LLM, and only then validates against
targets you are authorized to test.

> **Authorized testing only.** Rasd issues real requests to real systems. Only point it at
> assets you own or have explicit, written permission to test. Unauthorized testing is
> illegal in most jurisdictions. See [SAFETY.md](SAFETY.md).

---

## Why another scanner

| | Traditional scanners | Agentic pentesters (Strix, PentAGI, ...) | **Rasd** |
|---|---|---|---|
| Starting point | CVE list / crawler | a target | **today's new public exploits** |
| Noise | high | medium | **filtered: PoC quality triage** |
| Output | "maybe vulnerable" | PoC | **"this affects you, here is the evidence"** |
| Cost | low | high (long agent runs) | **low: only relevant CVEs get executed** |
| Model choice | n/a | usually one provider | **any provider, any key, any role** |

Rasd is not a replacement for Strix or PentAGI — it is the **triage layer in front of them**.
It decides what deserves a deep agentic run.

---

## How it works

1. **Feed** — pulls the [CVE-Watch](https://mra7.dev/cve-watch/) monthly reports (raw
   markdown from GitHub, no scraping) and parses every entry: CVSS, tier, artifacts,
   affected products and version ranges.
2. **Enrich** — EPSS probability and CISA KEV membership for every CVE.
3. **Fingerprint** — read-only HTTP probing of your assets. Detection signatures are
   **generated automatically from the feed's own Shodan queries**, so new products are
   covered the day they are listed.
4. **Match** — product tokens + parsed version ranges decide whether a CVE can affect an
   asset, with a confidence score.
5. *(Phase 2)* **Triage** — an LLM reads the PoC repository and scores it: real, working,
   or a stub; then compiles it into a safe, non-destructive probe template.
6. *(Phase 3)* **Validate** — probes run inside an isolated Docker sandbox behind a scope
   guard (allowlist, rate limit, no destructive payloads).

---

## Install

```bash
git clone https://github.com/3a7/rasd && cd rasd
uv venv && uv pip install -e .
# or: pipx install rasd
```

## Quick start

```bash
rasd init                       # config + models.yaml + database in ~/.rasd
rasd feed sync                  # last 2 months of CVE-Watch + EPSS + KEV
rasd feed ls --tier 1           # what the maintainers vetted today

rasd assets add https://staging.example.com --authorized --tag staging
rasd assets scan --all          # fingerprint (read-only)
rasd match run                  # which of today's CVEs can hit my assets
rasd match ls
```

Example output:

```
CVE-2026-142640 -> asset #1 (0.90) FireBox 3.1.10 inside affected range
CVE-2026-149483 -> asset #2 (0.50) Reposilite detected, version unknown
```

---

## Commands

| Command | What it does |
|---|---|
| `rasd init` | create config, models template and database |
| `rasd status` | counters for feed, assets, matches |
| `rasd feed sync [-m N]` | download + parse + enrich N monthly reports |
| `rasd feed ls [--tier 1] [--status watch] [--search X]` | browse the feed |
| `rasd feed show CVE-...` | full record for one CVE |
| `rasd assets add VALUE --authorized` | add an authorized target |
| `rasd assets scan [ID] --all` | fingerprint targets |
| `rasd match run / ls` | match and inspect results |
| `rasd models ls / add / test` | manage LLM providers |
| `rasd ask "..."` | smoke-test your model chain |

## Models: no vendor lock-in

`~/.rasd/models.yaml` maps **providers → keys → models**, and **roles → ordered chains**.
Any OpenAI-compatible endpoint works, including ones Rasd has never heard of:

```bash
rasd models add mylab --base-url https://llm.internal/v1 --api-key env:LAB_KEY --model my-model
```

* multiple keys per provider, rotated round-robin
* automatic failover down the role chain (`triage` → `fallback`)
* native adapters for `openai`, `anthropic`, `gemini`, `ollama`
* keys can be literal or `env:VAR_NAME`

```yaml
providers:
  anthropic: { type: anthropic, base_url: https://api.anthropic.com,
               keys: [env:ANTHROPIC_API_KEY], models: [claude-opus-5-5] }
  deepseek:  { type: openai, base_url: https://api.deepseek.com/v1,
               keys: [env:DEEPSEEK_API_KEY], models: [deepseek-v4-pro] }
roles:
  triage:  [deepseek/deepseek-v4-pro]
  analyst: [anthropic/claude-opus-5-5]
  fallback: [ollama/qwen3-coder]
```

## Safety model

* `assets add` refuses targets without `--authorized`
* private/loopback targets are skipped unless `safety.allow_private_targets: true`
* phase 1 only issues read-only `GET` requests
* destructive payloads are disabled by default and will stay opt-in
* every action is recorded in the `runs` table

## Layout

```
rasd/
  cli.py            command line
  config.py         ~/.rasd/config.yaml + models.yaml
  db.py             SQLAlchemy models (cves, assets, matches, runs)
  feed/parse.py     CVE-Watch markdown parser, product/version extraction
  feed/source.py    GitHub raw fetch
  feed/enrich.py    EPSS, CISA KEV, NVD
  assets/fingerprint.py   HTTP fingerprinting + feed-derived signatures
  match/matcher.py  version ranges + product tokens -> matches
  llm/client.py     multi-provider client with rotation and failover
```

## Roadmap

- [x] Phase 1 — feed mirror, enrichment, asset inventory, fingerprinting, matching
- [ ] Phase 2 — LLM PoC triage and probe compilation
- [ ] Phase 3 — sandbox executor with scope guard
- [ ] Phase 4 — reports (HTML/JSON/SARIF) and dashboard
- [ ] Phase 5 — Python SDK, MCP server, PyPI release

## License

AGPL-3.0-or-later. If you run a modified Rasd as a network service, you must publish your
changes. Commercial licensing is available for embedding Rasd in closed products.

Built by [mra7](https://mra7.dev).
