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

## Use it in GitHub Actions

1. In your repository, open **Settings → Secrets and variables → Actions** and add `GROQ_API_1`, `GROQ_API_2`, `GROQ_API_3` and `NVIDIA_NIM_API_KEY`.
2. Save this as `.github/workflows/sentinelgate.yml` and push:

```yaml
name: SentinelGate
on: [push, workflow_dispatch]
permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@v4
        with:
          repository: 0xp0p3ye/sentinelgate
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Let the proxy write its logs
        run: mkdir -p .sentinelgate/flows && sudo chown 1000:1000 .sentinelgate/flows
      - name: Scan
        run: ./start.sh scan
        env:
          GROQ_API_1: ${{ secrets.GROQ_API_1 }}
          GROQ_API_2: ${{ secrets.GROQ_API_2 }}
          GROQ_API_3: ${{ secrets.GROQ_API_3 }}
          NVIDIA_NIM_API_KEY: ${{ secrets.NVIDIA_NIM_API_KEY }}
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: sentinelgate-report
          path: .sentinelgate/reports/latest.json
          include-hidden-files: true
```

This scans the bundled Juice Shop, so the job is **expected to fail** with verdict `block`. That shows the gate works.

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
