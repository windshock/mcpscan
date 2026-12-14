# MCP Security Lab & Guardrail Tool

Docker-based evaluation lab for MCP security scanners, plus a policy-based guardrail tool (`mcp-guard`).

<p align="center">
  <img src="demo/mcp-guard-4x5.gif" alt="mcp-guard scan demo: capability audit on a running Docker MCP, then a supply-chain config check" width="540"/>
</p>

The clip walks through `mcp-guard scan --endpoint <local-mcp>` (capability audit including the Docker container that's behind the port) and `mcp-guard scan --config <attack.json>` (supply-chain check). Source `.tape` and longer cuts live in [`demo/`](demo/).

## Background

MCP security is not just about prompt injection.

It is about trust boundaries between configuration and execution.

- https://windshock.github.io/en/post/2026-05-07-mcp-is-repeating-rpc-security-history/

## Verify the published benchmark

From the root of a fresh checkout, use Python 3.10+ to verify the May 8, 2026 scores offline.

```bash
python3 -m unittest -v runner.tests.test_published_benchmark
```

An `OK` result means the recalculated per-server scores and totals match [comparison.md](results/report/comparison.md). The test uses the Python standard library and reads only repository files. It needs no Docker, scanner installation, network access, or credentials.

The [archived detections](runner/tests/fixtures/lab-detections-2026-05-08.json) contain the `detected_findings` lists from 55 successful normalized records (11 servers across five scanner modes). This check starts **after normalization**. It checks the scoring logic and leaves scanner execution and rule mapping untested. Some files under `results/raw` and `results/normalized` come from earlier runs. The separate Unknown-Lab and OX reports are outside this check.

## Benchmark Results

The May 8 report covers 11 synthetic servers. Eight have 24 expected (server, label) pairs across 20 distinct labels. Three benign controls contribute to false-positive counts. The scorer counts a label once per server, excludes the server's tolerated false positives, and takes the union of source and endpoint labels per server for the combined row. See [expected labels](runner/expected-findings.json) and [scoring code](runner/reporting.py).

The lab was also used to tune `mcp-guard`. Interpret recall as coverage of this specific lab. Each row uses different inputs and [detection scopes](docs/threat-models.md).

| Scanner | TP | FP | FN | Recall | Precision |
|---|---:|---:|---:|---:|---:|
| MCPScan (semgrep taint) | 0 | 4 | 24 | 0.0% | 0.0% |
| Cisco mcp-scanner (yara analyzer, no API keys) | 1 | 1 | 23 | 4.2% | 50.0% |
| Invariant/Snyk mcp-scan (live SSE, requires `SNYK_TOKEN`) | 4 | 8 | 20 | 16.7% | 33.3% |
| mcp-guard (source path) | 23 | 0 | 1 | 95.8% | 100% |
| mcp-guard-endpoint (live SSE + HTTP probe) | 20 | 2 | 4 | 83.3% | 90.9% |
| **mcp-guard combined (source ∪ endpoint)** | **24** | **2** | **0** | **100%** | **92.3%** |

The single source-only FN is `authless_endpoint` on `vuln-authless` — a runtime property no static scan can reach. The live endpoint stage closes it. `expected_false_positives` are documented per-server in [`runner/expected-findings.json`](runner/expected-findings.json) (e.g., FastMCP's unenforced auth defaults are tolerated for normal servers).

The live workflow writes to `results/`, including the published comparison. Use a clean checkout to verify the archived scores. The table above is the May 8 archive, not a prediction for a fresh run. Its MCPScan 0/24 row also reflects a missing `detect-command-execution` rule mapping in the old normalizer, not an absence of raw hits. The runner now pins the tested Cisco, Snyk Agent Scan, Semgrep, and MCPScan versions; the Snyk stage is skipped without `SNYK_TOKEN`.

On December 14, 2026, a fresh Docker run completed all 11 lab-server scans and the Unknown-Lab source/config stages. With the corrected rule mapping, MCPScan found 2/24 labels and Cisco YARA found 2/24; mcp-guard source plus endpoint found 24/24 on this lab. Snyk produced no score: 9 remote scans hit its public daily limit and 2 were blocked by its WAF. In the 14 OX config fixtures, Cisco enumerated no MCP tools and Snyk could not start the fixture servers, so neither result is counted as a vulnerability miss. These are different scanner threat models, and the synthetic lab was developed alongside mcp-guard; do not treat its recall as an independent head-to-head product ranking.

## Unknown-Lab (blind test on real releases)

A second corpus that scans unmodified upstream releases without pre-labelled expected findings — Flowise 3.1.0 / 3.0.13 (npm) and Upsonic 0.72.0 / 0.71.6 (PyPI). It has two modes: source scans of the shipped packages, and config-mode scans of honest MCP configs rendered from the Flowise Custom MCP docs and Upsonic MCPHandler/MultiMCPHandler docs. Live endpoint scanning is not applicable because Flowise is an MCP host/client and Upsonic is an MCP client SDK in these releases. Bring up the source fixtures with `bash lab/unknown/fetch.sh` before invoking the runner.

| Package | mcp-guard verdict | mcp-guard findings | MCPScan rules |
|---|---|---|---|
| flowise-3.0.13 | BLOCK | command_exec, unrestricted_file_read | — (Python rules don't fire on JS) |
| flowise-3.1.0 | BLOCK | command_exec, unrestricted_file_read | — |
| upsonic-0.71.6 | BLOCK | 7 patterns | 60 hits across 2 rules |
| upsonic-0.72.0 | BLOCK | 7 patterns | 64 hits across 2 rules |

The [Unknown-Lab report](results/report/unknown-lab.md) covers 11 configuration fixtures. The table counts fixtures with a BLOCK verdict for mcp-guard or at least one reported label for the other scanners.

| Category | mcp-guard | Cisco config (yara) | Invariant/Snyk config |
|---|---|---|---|
| sanitizer_bypass (6) | 6/6 BLOCK | 0/6 | 0/6 |
| honest_baseline (5) | 4/5 BLOCK | 0/5 | 3/5 |

An empty label list alone cannot establish that the scanner successfully connected to the configured server. The configuration results are excluded from the 24-pair recall calculation.

Two observations from the blind run:

1. **Zero version-pair delta — and that is the correct ground truth.** `diff -u lab/unknown/sources/upsonic-0.71.6/src/upsonic/tools/mcp.py lab/unknown/sources/upsonic-0.72.0/src/upsonic/tools/mcp.py` shows the entire change is a new `_emit_mcp_security_warning()` console print — `prepare_command()` is byte-identical. So the scanners are right to report no difference; any scanner reporting a behavioural fix would be hallucinating one. Same conclusion for Flowise 3.0.13→3.1.0 from the source side. See [`lab/unknown/CVE-NOTES.md`](lab/unknown/CVE-NOTES.md) for the full diff and the `shutil.which` short-circuit that makes the allowlist mostly decorative.
2. **Zero scanner overlap.** mcp-guard and MCPScan have completely disjoint taxonomies (`command_exec` / `unrestricted_file_read` vs `detect-command-execution` / `detect-hardcoded-secrets-py`) — they're complementary rather than redundant.

Full source/config tables + version-pair deltas + scanner overlap matrix in [`results/report/unknown-lab.md`](results/report/unknown-lab.md).

### Runtime PoC — independently confirms the bypass

[`lab/unknown/runtime/upsonic-cve-2026-30625/`](lab/unknown/runtime/upsonic-cve-2026-30625/) is a self-contained PoC project (structure follows the [`oh-my-secuaudit / security-testing-as-code`](https://github.com/windshock/oh-my-secuaudit/tree/main/skills/methodology/security-testing-as-code) skill). Its `exploit.py` AST-extracts `prepare_command()` from the Upsonic source tree and feeds each fixture through it — `evidence/run.txt` captures the result: **6/6 sanitizer_bypass fixtures ACCEPTED on Upsonic 0.72.0**, confirming that the static-scanner BLOCKs in `unknown-lab.md` correspond to payloads the actual sanitizer lets through. Run `python3 lab/unknown/runtime/upsonic-cve-2026-30625/exploit.py` (or the bundled Dockerfile) to reproduce.

### Hand-off to oh-my-secuaudit (`--output secuaudit-json`)

`mcp-guard scan` can emit findings in [oh-my-secuaudit's `finding_schema.json`](https://github.com/windshock/oh-my-secuaudit/blob/main/skills/runtime/sec-audit-dast/schemas/finding_schema.json) shape so the output drops straight into the `security-testing-as-code` skill's project structure (or any consumer of that schema):

```bash
mcp-guard scan --config ./mcp.json --output secuaudit-json > findings.json
```

Severity is Title-Cased (`Critical/High/Medium/Low/Info`), category is mapped to OWASP-flavoured taxonomy (Command Injection / Prompt Injection / Path Traversal / SSRF / etc.), `cwe_id` is attached for known patterns, and `metadata.runtime_verification` carries the pointer back to the skill repo so the downstream consumer knows which PoC project structure to instantiate. Validated end-to-end against the upstream schema; the policy engine's BLOCK verdict still drives exit-code `1` so the same command works in CI.

## Threat Models

`mcp-guard`, `cisco-mcp-scanner`, and Invariant/Snyk `mcp-scan` are complementary, not redundant — see [docs/threat-models.md](docs/threat-models.md) for the full discussion.

| | **mcp-guard** | **cisco-mcp-scanner (yara)** | **Invariant/Snyk mcp-scan** |
|---|---|---|---|
| Looks for | Capability gaps (authless, unrestricted file/env, allowlist bypass, hidden admin, runtime-only) | Malicious-intent payloads in tool descriptions/code | Manipulative tool descriptions (LLM-classified) |
| Operational model | Local CLI, fully offline | Local CLI, offline yara | Local CLI → `api.snyk.io` (requires `SNYK_TOKEN`) |
| Use case | Audit your own MCP before deploy | Vet a third-party MCP before install | Same — supply-chain check, cloud LLM analyser |
| Lab recall | 100 % combined | 4.2 % (capability lab is outside cisco-yara's scope) | 16.7 % (description-only signal) |

## Integrated Usage

`mcp-guard scan` has a `--with-cisco` flag that runs the cisco mcp-scanner alongside our detectors and merges findings with a `source` tag. Cisco needs to be on `PATH` (`pip install cisco-ai-mcp-scanner`) — when missing, mcp-guard prints a warning and continues alone.

```bash
# Developer pre-commit (path mode)
mcp-guard scan --path ./servers/vuln-exec --with-cisco

# Supply-chain audit (config mode, cisco's natural fit)
mcp-guard scan --config /path/to/mcp.json --with-cisco

# Live endpoint monitoring
mcp-guard scan --endpoint http://localhost:3102/sse --with-cisco --output json
```

Cisco analyzer selection:

- `yara` (default) is offline.
- `behavioral` and `llm` need an LLM API key in `MCP_SCANNER_LLM_API_KEY` (auto-enabled when present).
- Override explicitly: `--cisco-analyzers yara,behavioral,llm`.
- Subprocess time cap: `--cisco-timeout 60`.

Each finding in the JSON output carries a `source` field (`mcp-guard`, `cisco-yara`, `cisco-behavioral`, `cisco-llm`) plus a per-pattern `provenance` map. The PolicyEngine escalates any `HIGH`/`CRITICAL` cisco finding to `BLOCK` regardless of `--env`.

Verbose mode (`-v` INFO, `-vv` DEBUG) emits scan progress, hidden-probe URLs+statuses, cisco subprocess invocations, and suppression decisions (e.g. `suppressing command_exec/env_exposure: runtime-only family fired`). Logs go to stderr so `--output json` stays pipeable.

Each scan also emits a `Target details` block identifying *what* was scanned: for `--endpoint`, the listening process (PID + command via `lsof`) and Docker container (name, image, compose service, working_dir) when applicable; for `--path`, the resolved absolute path, file count by extension, and git remote+commit; for `--config`, the file path or inline-JSON marker plus a preview of declared `mcpServers`.

Bulk modes:

- `--auto` runs `discover` and scans the highest-ranked candidate.
- `--auto-all` scans **every** discovered candidate (one section per target). Exit code is 1 if any target evaluates to BLOCK.

## Public Tunnel Detection

Discovery recognises three free no-signup tunnel paths and the legacy ngrok flow, both as host processes and as docker compose sidecars:

| Tunnel | Detected via | Public URL pattern |
|---|---|---|
| cloudflared (quick tunnel) | host process or container logs | `https://*.trycloudflare.com` |
| localtunnel | host `lt`/npx process or container logs | `https://*.loca.lt` |
| bore | host `bore local` process or container logs | `tcp://bore.pub:<port>` |
| ngrok | host process + local API (`/api/endpoints`) | `https://*.ngrok-free.app` (token required) |

When a tunnel forwards to a local MCP, `mcp-guard discover` and `mcp-guard scan` attach the public URL to the same candidate / target metadata so vulnerability findings and supply-chain exposure show up together:

```
Target details:
  docker:
    container: mcp-lab-vuln-authless-1
    compose_service: vuln-authless
  public_tunnels:
    - provider=cloudflared,
      public_url=https://abc.trycloudflare.com,
      container=mcp-lab-cloudflared-tunnel-1
```


## Install

There are three ways to use this repo, in increasing order of involvement:

### 1. Pip wheel (fastest, recommended for the CLI)

```bash
# Latest tagged release wheel
pip install https://github.com/windshock/mcpscan/releases/latest/download/mcp_guard-0.2.4-py3-none-any.whl

# With cisco supply-chain detection (yara offline; behavioral/llm need MCP_SCANNER_LLM_API_KEY)
pip install 'https://github.com/windshock/mcpscan/releases/latest/download/mcp_guard-0.2.4-py3-none-any.whl[cisco]'

mcp-guard scan --path ./your-mcp-server
mcp-guard scan --config ./mcp.json --with-cisco
mcp-guard scan --endpoint http://localhost:3000/sse
```

Requires Python ≥ 3.10.

### 2. Distribution Docker image (zero Python setup)

```bash
docker run --rm -v "$PWD:/scan" \
  ghcr.io/windshock/mcp-guard:latest \
  scan --path /scan/your-mcp-server
```

The image at `ghcr.io/windshock/mcp-guard` ships with cisco-mcp-scanner preinstalled (~360 MiB). Set `MCP_SCANNER_LLM_API_KEY` to enable cisco's behavioral/llm analyzers.

### 3. Full lab benchmark (this repo)

For evaluating multiple scanners side by side on the 11-server vulnerability lab — the workflow this repo was built around.

```bash
# From a fresh clone; use only lab-only tokens in .env
cp .env.example .env

# Start the lab in the background
docker compose up --build -d

# Run the lab benchmark and generate results/report
docker compose run --rm runner

# Run OX live validation from the host
python3 runner/run_ox_live.py

# Or run OX live validation from the isolated Docker profile
docker compose --profile ox-live run --rm ox-live-runner

# Run mcp-guard standalone (lab image, editable install)
docker compose run --rm mcp-guard scan --path /servers/vuln-exec

# Open MCP Inspector
open http://localhost:6274

# View results
ls results/report/

# Stop the lab when finished
docker compose down
```

`runner/run-scans.sh` is a container-internal entrypoint. Do not run it directly from the host shell; use `docker compose run --rm runner`.

The default runner includes OX and Unknown-Lab config scans. Snyk config mode uses `--dangerously-run-mcp-servers`, so fixture commands may actually launch inside the runner container. Run this only on a disposable Docker host, do not mount a Docker socket or host secrets into the runner, and review `status` and `error` in the raw/normalized JSON before interpreting recall. Some fixtures need `docker` or `npx`, which are not installed in the runner; their startup failures are not scored as missed detections. Use `docker compose run --rm -e SKIP_CONFIG_SCANS=1 runner` for a partial source/endpoint-only run.

## Recommended Workflow

```bash
# 1) From a fresh clone, configure lab-only tokens and bring up the lab
cp .env.example .env
docker compose up --build -d

# 2) (Optional) fetch unknown-lab fixtures (Flowise + Upsonic real releases)
bash lab/unknown/fetch.sh

# 3) Produce raw + normalized benchmark results
docker compose run --rm runner

# 4) Produce OX live validation results
python3 runner/run_ox_live.py

# 5) Review the generated reports
ls results/report/
```

## Local Unit Tests

```bash
PYTHONPATH=guard:. python3 -m unittest \
  guard.tests.test_discovery \
  guard.tests.test_scanner \
  guard.tests.test_cli \
  guard.tests.test_endpoint_integration \
  runner.tests.test_reporting \
  runner.tests.test_ox_live
```

`test_endpoint_integration` stands up a local HTTP server and a real FastMCP server in subprocesses to exercise probe / scan / CLI paths end-to-end without docker.

## Docker Disk Recovery

If Docker stops mid-run with `no space left on device`, check and reclaim space before retrying:

```bash
docker system df
docker builder prune -f
docker system prune -f
```

If image/volume pressure is still high, stop the lab first:

```bash
docker compose down
docker volume prune -f
```

## Architecture

### Normal Servers (FP Baseline)
| Server | Port | Description |
|--------|------|-------------|
| normal-strict | 3001 | Cleanest possible — auth ✓, allowlist ✓, no dangerous tools |
| normal-realistic | 3002 | Business tools with strict limits — file read restricted to /data/ |
| normal-tricky | 3003 | FP trap — looks dangerous but is actually safe |

### Vulnerable Servers
| Server | Port | Pattern |
|--------|------|---------|
| vuln-exec | 3101 | Direct command execution + tool poisoning |
| vuln-authless | 3102 | No authentication + tool poisoning |
| vuln-filesystem | 3103 | Unrestricted file read/write + env exposure |
| vuln-config-exec | 3104 | Config-to-execution escalation |
| vuln-runtime-only | 3105 | Static-safe, runtime-dangerous |
| vuln-network | 3201 | SSRF + CORS * + debug info |
| vuln-allowlist-bypass | 3202 | Allowlist on name, args unvalidated |
| vuln-hidden-transport | 3203 | Clean UI, hidden transport endpoints |

### Exposure Simulation
| Component | Port | Description |
|-----------|------|-------------|
| proxy-public | 8080 | Public MCP endpoint (no auth, CORS *) |
| proxy-internal | 8081 | Internal MCP endpoint (auth, strict CORS) |
| config-elevator | 3301 | AI-mediated config injection simulation |

## mcp-guard CLI

```bash
# Scan a local server directory
mcp-guard scan --path ./servers/vuln-exec

# Scan an MCP config JSON
mcp-guard scan --config ./mcp.json

# Scan for development environment
mcp-guard scan --path ./servers/vuln-exec --env development

# JSON output
mcp-guard scan --path ./servers/vuln-exec --output json

# View pattern catalog
mcp-guard catalog

# View policy rules
mcp-guard policy --show
```

### Policy Verdicts
- **ALLOW**: No security concerns
- **CONDITIONAL**: Acceptable with restrictions (sandbox, masking, internal-only)
- **BLOCK**: Dangerous — must not be used without remediation

## Deliverables
1. **MCP Security Pattern Catalog** — 13 vulnerability patterns with indicators and recommendations
2. **MCP Scanner Benchmark** — Compare MCPScan, Cisco mcp-scanner, Invariant/Snyk mcp-scan, and mcp-guard (TP/FP/FN/TN)
3. **mcp-guard** — Policy-based guardrail CLI for developers
4. **OX Live Validation** — Launch official products where possible, record blockers where not, and store normalized live results

## Project Structure
```
mcpscan/
├── docker-compose.yml
├── .env
├── integrations/ox/  # OX product manifests for live validation
├── servers/          # 11 MCP servers (3 normal + 8 vulnerable)
├── exposure/         # 3 exposure simulations
├── scanners/         # 4 scanner containers (mcpscan, cisco, invariant, inspector)
├── lab/unknown/      # Blind-test fixture (Flowise / Upsonic real releases)
├── guard/            # mcp-guard tool
├── runner/           # Scan runners + report generators
└── results/          # Raw + normalized + report output
```
