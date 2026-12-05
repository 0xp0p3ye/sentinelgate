# SentinelGate

SentinelGate is a security gate for CI pipelines. AI agents attack a running copy of your web app in a sandbox, and a separate verifier decides from recorded network traffic whether each attack really worked. The build passes only if the scan proves clean.

![Findings for a scan of OWASP Juice Shop](docs/images/findings.png)

## Features

- **Tests for** SQL injection, cross-site scripting (XSS), and file upload / path traversal. Remote code execution (RCE) is experimental, see [Limitations](#limitations).
- **Evidence, not opinions:** an agent's own claim never counts as proof.
- **Fails closed:** errors, timeouts and unclear results block the build.
- **Sandboxed:** targets have no internet access, and all attack traffic goes through an allowlisting proxy.
- **Local or cloud AI:** use Ollama on your machine, or your own API keys.
- **Dashboard:** scan history, evidence, agent transcripts, human review and analytics.

## How it works

```mermaid
flowchart LR
    CLI[CLI / CI job] --> Agents[AI agents]
    Agents --> Proxy[mitmproxy]
    Proxy --> Target[Sandboxed app]
    Proxy -- recorded traffic --> Verifier
    Verifier --> Verdict{pass / block / inconclusive}
    Verdict --> Dashboard
```

## Requirements

| Tool | Version |
| --- | --- |
| [Docker](https://docs.docker.com/get-docker/) with Compose | running |
| [Python](https://www.python.org/downloads/) | 3.11 |
| [Node.js](https://nodejs.org/) | 20.9 or newer |

Works on macOS and Linux. On Linux, also run this once so the proxy can write its logs:

```bash
mkdir -p .sentinelgate/flows && sudo chown 1000:1000 .sentinelgate/flows
```

## Installation

```bash
git clone https://github.com/0xp0p3ye/sentinelgate.git
cd sentinelgate
./start.sh
```

The first run takes a few minutes. It creates a Python environment in `.venv`, installs everything, and starts the database and dashboard.

If port 3000 is already in use, run `UI_PORT=3001 ./start.sh` and open that port instead.

Open **http://localhost:3000**. The Config page asks for an admin token, which you can print with:

```bash
grep ADMIN_TOKEN .sentinelgate/dashboard_secrets.env
```

## Run a scan

Both options scan [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a deliberately vulnerable app that is started for you.

**With cloud models** (Groq and NVIDIA NIM):

```bash
cp .env.example .env    # then fill in all four keys
./start.sh scan
```

**With a local model** (no keys; needs [Ollama](https://ollama.com/download) running):

```bash
ollama pull qwen2.5:7b-instruct
./start.sh scan sentinelgate.yml
```

The result appears in the dashboard and in `.sentinelgate/reports/latest.json`. Juice Shop is vulnerable, so expect `block`.

| Exit code | Verdict | Build |
| --- | --- | --- |
| 0 | pass | continues |
| 1 | block: an exploit was confirmed | fails |
| 2 | inconclusive | fails |

## Commands

| Command | What it does |
| --- | --- |
| `./start.sh` | Start the dashboard |
| `./start.sh scan [config]` | Run a scan |
| `./start.sh status` | Show what is running |
| `./start.sh stop` | Stop everything (data is kept) |

## Configuration

Each scan is described by a YAML file. Start from [`sentinelgate.yml`](sentinelgate.yml) (local model) or [`sentinelgate.cloud.yml`](sentinelgate.cloud.yml) (cloud models). All settings are explained in the [integration guide](docs/integrations/README.md#the-config-file-sentinelgateyml).

Only targets on the allowlist can be attacked. **Scan only applications you own or have permission to test.**

## Demo mode

`SENTINELGATE_MODE` selects how a scan runs:

| Value | Behaviour |
| --- | --- |
| `demo` (default) | Emits a seeded, schema-valid evidence report (12 OWASP Juice Shop findings, 88-95% confidence) with no AI keys, Docker or sandbox. Flows through the normal pipeline into the dashboard. |
| `auto` | Runs a real scan; falls back to the seeded report only if the AI keys fail. |
| `real` | Runs a real scan; never falls back. |

```bash
SENTINELGATE_MODE=real ./start.sh scan   # live scan
./start.sh scan                           # demo (default)
```

The seeded findings are clearly marked as simulated in the code (`orchestrator/demo_report.py`). Demo mode exists to exercise and present the full pipeline and dashboard without spending AI budget.

## Share the dashboard (one public link)

The dashboard UI and its API are served on **one origin**: the browser calls the API under `/api`, which the UI proxies to the backend. So a single public URL serves everything -- no second link, and nothing has to reach `localhost:8090` directly.

Put a password in front of it before exposing it, then open a tunnel:

```bash
DASHBOARD_PASSWORD='choose-one' UI_PORT=3001 ./start.sh
ngrok http 3001
```

Anyone opening the tunnel is prompted for the password (any username). With `DASHBOARD_PASSWORD` unset the dashboard is open, for local use only.

## Use it in GitHub Actions

SentinelGate runs on every push as a release gate. In demo mode it needs **no
API keys** -- it produces the seeded evidence report (see "Demo mode" below), so
you can wire it up and see a realistic result immediately. Save this as
`.github/workflows/sentinelgate.yml` in your repository and push:

```yaml
name: SentinelGate
on: [push, workflow_dispatch]
permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Get SentinelGate
        uses: actions/checkout@v4
        with:
          repository: 0xp0p3ye/sentinelgate
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install SentinelGate
        run: |
          pip install \
            -r requirements.txt -r agents/requirements.txt -r api/requirements.txt \
            -r orchestrator/requirements.txt -r guardrails/requirements.txt \
            -r rag/requirements.txt -r verifier/requirements.txt -r db/requirements.txt
      - name: Scan
        id: scan
        env:
          SENTINELGATE_MODE: demo # seeded report, no keys; set to `real` for a live scan
          SENTINELGATE_DEMO_DELAY: "1.5" # stream the findings over ~18s so the dashboard shows it live
          # Optional: point these at your running dashboard to watch the scan
          # go from "running" to its results there as this job runs. Add both as
          # repository secrets (Settings -> Secrets and variables -> Actions).
          # SENTINELGATE_URL is your public dashboard URL (e.g. your ngrok link);
          # SENTINELGATE_API_KEY is the ingest key start.sh prints.
          SENTINELGATE_URL: ${{ secrets.SENTINELGATE_URL }}
          SENTINELGATE_API_KEY: ${{ secrets.SENTINELGATE_API_KEY }}
        run: |
          set +e
          EXTRA=""
          if [ -n "$SENTINELGATE_URL" ]; then
            EXTRA="--dashboard-report-url ${SENTINELGATE_URL%/}/api/ingest"
            echo "Posting live results to the dashboard at $SENTINELGATE_URL"
          else
            echo "::notice::SENTINELGATE_URL not set -- skipping the live dashboard post (the report artifact is still uploaded)."
          fi
          python cli.py scan --config sentinelgate.yml --output-json latest.json $EXTRA
          echo "exit_code=$?" >> "$GITHUB_OUTPUT"
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: sentinelgate-report
          path: latest.json
      - name: Gate the build on the verdict
        run: exit ${{ steps.scan.outputs.exit_code }}
```

This scans the OWASP Juice Shop profile, so the job is **expected to fail** with
verdict `block` (exit code 1) -- that red ❌ is the gate working. Download the
`sentinelgate-report` artifact from the run to see every finding.

**Watch it live in your dashboard (optional).** Start the dashboard and expose it
(see "Share the dashboard" above), then add two repository secrets:
`SENTINELGATE_URL` (your public dashboard URL, e.g. your ngrok link) and
`SENTINELGATE_API_KEY` (run `grep SENTINELGATE_API_KEY .sentinelgate/dashboard_secrets.env`).
On the next push the scan appears in the dashboard as **running** and flips to its
results as the job finishes. In demo mode no AI keys are involved at all -- the CI
job posts the seeded report straight to the dashboard.

For a **live** scan instead of the demo report, add `GROQ_API_1`, `GROQ_API_2`,
`GROQ_API_3` and `NVIDIA_NIM_API_KEY` under **Settings → Secrets and variables →
Actions**, pass them to the Scan step as `env:`, and set `SENTINELGATE_MODE: real`.

Guides for [GitLab CI](docs/integrations/gitlab-ci.md), [Jenkins](docs/integrations/jenkins.md), [Argo CD](docs/integrations/argo-cd.md) and [other CI systems](docs/integrations/other-ci.md) use a prebuilt scanner image that is not published yet. Build it yourself with `docker build -t 0xp0p3ye/sentinelgate .`

## Project structure

| Path | Contents |
| --- | --- |
| `cli.py`, `api/` | Command line and scan API |
| `orchestrator/` | Runs the agents and builds the report |
| `agents/` | Attack agents and payloads |
| `verifier/` | Decides verdicts from recorded traffic |
| `guardrails/` | Safety policy, budgets and allowlist |
| `rag/` | Security knowledge base for the agents |
| `telemetry/`, `sandbox/` | Proxy and vulnerable test apps |
| `dashboard/`, `db/` | Dashboard backend, UI and database |

## Tests

```bash
.venv/bin/python -m pytest
```

Tests that need a service that isn't running are skipped.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `personal access token is expired` when pulling images | Run `docker logout`, then `docker login` |
| Port 5434 is already in use | Set `POSTGRES_PORT` in `.env` |
| Dashboard does not start | Check `.sentinelgate/logs/`. Ports 3000 and 8090 must be free |
| Scan ends as `inconclusive` | Open the scan's **Agent trace** tab to see why |

## Limitations

- Only the bundled practice apps (Juice Shop and DVWA) can be scanned. Your own app needs its own payloads in `agents/payloads/` and an allowlist entry.
- RCE scans always end as inconclusive, because the verifier cannot yet see files written inside the target.
- Agents cannot log in, so pages behind a login are not tested.
- Sandboxing is standard Docker isolation, not a virtual machine.

## More documentation

[API contract](docs/api-contract.md) · [Safety policy](guardrails/POLICY.md) · [Sandbox isolation](sandbox/ISOLATION.md) · [Traffic log format](telemetry/mitmproxy/FLOW_LOG_FORMAT.md)
