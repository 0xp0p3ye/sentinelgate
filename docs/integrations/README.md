# SentinelGate CI/CD integrations

SentinelGate is an autonomous, multi-agent, LLM-driven web-application **security gate** for
CI/CD. It is packaged the way Trivy is: a single Docker image, a CLI, and an exit code you can
drop into any pipeline that can run a container. Unlike Trivy, it does not read your source code
or an SBOM. It is a **dynamic** (DAST-style, closer to OWASP ZAP) gate: it stands up a team of
specialist exploit agents that **detonate real payloads** (SQLi, XSS, RCE, upload/traversal)
against a **live, running copy of the target app** inside a Docker sandbox, and an independent
Verifier confirms exploitability **only from real captured telemetry** (the proxied HTTP flows,
a DB canary, an out-of-band callback), never from an agent's own self-report. The build-gating
result is a single exit code.

This page is the **authoritative, platform-independent reference**. Every per-platform page
below builds on the shared contract defined here (the image, the CLI, the exit codes, the config
file, and the live-sandbox requirement) and defers to this page for it.

---

## If you already know Trivy

The mental-model shift in one paragraph: **Trivy answers "does this artifact contain a known
vulnerable component?" by statically matching a filesystem, image, or SBOM against a CVE
database. It needs nothing running.** SentinelGate answers a different question, "can an attacker
actually exploit this *deployed* app right now?", and to answer it honestly it must run the app,
attack it, and observe the result. So the two differ on three axes that change how you wire them
up:

| | Trivy | SentinelGate |
|---|---|---|
| Analysis type | Static (SAST/SCA-style, CVE match) | Dynamic (DAST-style, live exploitation) |
| What you point it at | A filesystem, image, or SBOM (no app running) | A **live, running** target behind a proxy |
| What "finding" means | A component matches a known CVE | The Verifier saw real telemetry prove exploitation |
| Pipeline footprint | One container, reads files | A sandbox you stand up first (target + proxy + flow log), then the scanner container |
| Runtime | Seconds to minutes | Minutes to tens of minutes (an LLM agent loop against a live app) |

If you take one thing from this table: SentinelGate has the same "it is just a container + an
exit code" portability as Trivy, but it is **heavier**, because a dynamic scan needs a live
target to attack. That standing-up step is the one genuinely new thing in your pipeline, and it
is covered in [its own section](#the-one-thing-thats-different-from-a-static-scanner) below.

### Prerequisites (every platform)

- The ability to **run containers** on your runner (Docker, or a Docker-capable executor).
- The published scanner image `0xp0p3ye/sentinelgate:latest` and its companion proxy image
  `0xp0p3ye/sentinelgate-mitmproxy:latest` (both on Docker Hub, see below).
- The ability to **stand up the live sandbox** (the target app + the proxy + a shared flow-log
  directory) before the scan step.
- A **BYOK LLM key** on any hosted/cloud runner. The zero-config `local` provider uses an
  on-box Ollama that a hosted runner does not have, so hosted CI must bring a cloud key
  (see [BYOK keys](#byok-keys)).

---

## The universal contract

Everything in this section is identical on every platform. The per-platform pages only differ in
*how* they express these same primitives (an `action.yml` input, a Jenkins `sh` step, an Argo CD
hook, a `.gitlab-ci.yml` job).

### Published images

| Image | Role |
|---|---|
| [`0xp0p3ye/sentinelgate:latest`](https://hub.docker.com/r/0xp0p3ye/sentinelgate) | The scanner: CLI + orchestrator + exploit agents + Verifier. |
| `0xp0p3ye/sentinelgate-mitmproxy:latest` | The egress/telemetry bridge (**required**). Sole network path to the target, and the source of the JSONL evidence the Verifier reads. |

### The CLI: what you append to `docker run`

The scanner image's `ENTRYPOINT` is fixed to `["python3", "/app/cli.py"]`. There is no baked-in
`CMD`, so **whatever you append to `docker run <image>` is passed straight to the CLI** -- you
append the `scan` subcommand and its flags. The minimal shape (mount your checkout as the
workspace so `--config`, the `--output-json` report, and the git-based build identity all
resolve):

```bash
docker run --rm \
  -v "$PWD:/workspace" -w /workspace \
  0xp0p3ye/sentinelgate:latest \
  scan --config sentinelgate.yml --output-json sentinelgate-evidence.json
```

That form still needs a live target and proxy to attack (see the next section) and a build
identity it can resolve from the mounted workspace -- a `.git` checkout, `$GITHUB_SHA`, or an
`image_digest:` in the config -- or it exits `2` before it scans anything. The full flag set:

| Flag | Required | Meaning |
|---|:---:|---|
| `--config <path>` | yes | Path to a `sentinelgate.yml` target config (see [the config shape](#the-config-file-sentinelgateyml)). |
| `--output-json <path>` | yes | Where to write the full JSON evidence report. |
| `--vuln-classes sqli,xss,rce,upload_traversal` | no | Comma-separated subset; **overrides** the config file's `vuln_classes`. |
| `--llm-provider local\|openai\|anthropic` | no | Overrides the config file's `llm.provider`. |
| `--llm-api-key-env <ENV_VAR_NAME>` | no | The **name** of the env var holding the BYOK key -- **never the key value**. |
| `--confidence-threshold <float>` | no | Overrides the config's `confidence_threshold`. Must be `>= 0.7` (the guardrail-policy floor). |
| `--dashboard-report-url <url>` | no | POST the evidence report to a reporting dashboard. Omit to skip reporting. |

`--config` and `--output-json` are the only required flags. A bad or missing invocation (e.g. a
missing `--config`) exits `2`, which CI treats as a failing gate like any other non-zero exit.

### Exit codes: the gate result

The exit code is a direct mapping from the report's `gate_verdict`. Quoted verbatim from
[`docs/api-contract.md` §4](../api-contract.md):

> | Exit code | `gate_verdict` | CI behavior |
> |---|---|---|
> | `0` | `pass` | Build may proceed. |
> | `1` | `block` | Fail the build. |
> | `2` | `inconclusive` | **Fail the build — treat exactly like `1`.** |
>
> **The only exit code that may pass a build is `0`.** Everything else blocks: not just `1` and
> `2`, but any abnormal termination the CLI's own exit code can't even express cleanly — an OOM
> kill (`137`), a CLI crash, a Docker image that fails to start, a backend that's unreachable, or
> an evidence report that fails to validate against `evidence_report.schema.json`.

This is **fail-closed by design.** Every CI integration MUST use **"did this step exit `0`?"** as
the pass condition, never "did it avoid exit `1`?". Concretely, that means:

- **Do not** wrap the scan in `|| true`, `continue-on-error`, `ignoreFailure`, or anything that
  swallows a non-zero code.
- **Do** let exit `2` fail the build exactly like exit `1`. Exit `2` exists as a distinct code
  only so an operator can see *why* a build was blocked (a confirmed exploit vs. "the gate itself
  could not finish"), not so it can be treated as a soft pass.

### The config file (`sentinelgate.yml`)

Trivy-style: you point the tool at a config file, not a blind URL. The config is the **only**
place scan parameters are set; a CI workflow supplies overrides as flags/env, never a UI. Full
shape (commented keys are optional):

```yaml
target:
  # How the deployment's allowlist identifies the target: a Compose-fragment path OR a bare
  # target id (e.g. the container name "juice-shop" on the shared sandbox network). The scanner
  # resolves this to an allowlist entry and attacks its base_url through the proxy -- it does NOT
  # stand the target up for you. You bring the target up first (see the live-sandbox section).
  ref: ./sandbox/juice-shop/docker-compose.fragment.yml
  name: "OWASP Juice Shop"

vuln_classes: [sqli, xss, rce, upload_traversal]  # request only the classes this target exposes

llm:
  provider: local                              # local (zero-config Ollama) | openai | anthropic
  # api_key_env: SENTINELGATE_OPENAI_API_KEY   # non-local only: the NAME of the env var, never the value
  # scope: planning_and_raw_content            # required for the cloud exploit-generation path
  # raw_content_tradeoff_acknowledged: true    # required whenever scope: planning_and_raw_content

budget:
  max_steps: 80
  max_tokens: 220000
  max_wall_clock_seconds: 2400

confidence_threshold: 0.7      # upper bound; the guardrail-policy floor is also 0.7
confidence_review_floor: 0.05  # lower bound

# dashboard_report_url: http://localhost:8090/ingest   # optional: omit to skip reporting
# image_digest: sha256:...                              # optional build identity (see below)
```

Two real examples ship in the repo: [`sentinelgate.yml`](../../sentinelgate.yml) (the
zero-config, local-Ollama example) and [`.github/sentinelgate.ci.yml`](../../.github/sentinelgate.ci.yml)
(a cloud-BYOK example with the `scope`/`raw_content_tradeoff_acknowledged` keys set).

### Build identity is required before any scan

The scan needs to know **which build** it is gating, as distinct from the scan run itself. The
CLI resolves this, in order, and **exits `2` before it scans anything** if none of these resolve:

1. `$GITHUB_SHA`, if set and matching `^[0-9a-f]{7,40}$`. The CLI reads this from the
   environment **inside the container**, so the runner must both set it *and* forward it into the
   container (`docker run -e GITHUB_SHA ...`); exporting it only on the host is not enough.
2. `git rev-parse HEAD`, run inside the container. This needs a `.git` checkout in the mounted
   `/workspace` (the scanner image ships `git` for exactly this fallback).
3. `image_digest:` in the config file.

This bites platforms that do **not** give you a git checkout in the scan's workdir (notably Argo
CD, and some GitLab/Jenkins setups). On those, forward `$GITHUB_SHA` into the container with
`docker run -e GITHUB_SHA ...` (value set to your commit), or put `image_digest:` in the config,
or make sure a `.git` directory is present in `/workspace`.

---

## The one thing that's different from a static scanner

A static scanner reads files. SentinelGate attacks a **live target**, so your CI job must stand
up three things **before** the scan step, **in this order**. Each per-platform page gives the
concrete, copy-pasteable how; this is the shape they all implement.

**1. A flow-log directory** shared between the proxy (which writes it) and the scanner (which
reads it). Create it **first**: on Linux/CI it must already exist and be writable by **uid 1000**
before the proxy mounts it, or Docker auto-creates it `root:root` and the proxy container exits
(fail-closed):

```bash
mkdir -p "$PWD/.sentinelgate/flows"
sudo chown 1000:1000 "$PWD/.sentinelgate/flows"   # Linux/CI only; Docker Desktop on macOS does not need this
```

**2. The target app**, in a container, on an **internal** Docker network, with **no published
host port**. The only path in is the proxy. For the bundled target:

```bash
docker network create --internal sentinelgate-sandbox-juice
docker run -d --name juice-shop --network sentinelgate-sandbox-juice \
  -e NODE_ENV=unsafe bkimminich/juice-shop:v20.3.0
```

(`NODE_ENV=unsafe` loads Juice Shop's shipped `config/unsafe.yml`, which disables its
`safetyMode` so the in-scope challenges are actually reachable inside a container.)

**3. The mitmproxy egress bridge**, joined to the same internal network, publishing its proxy
port on loopback and mounting the flow-log directory from step 1. This is the **sole** network
path to the target **and** it logs every proxied request/response as the JSONL evidence the
Verifier reads:

```bash
docker run -d --name mitmproxy --network sentinelgate-sandbox-juice \
  -p 127.0.0.1:8080:8080 \
  -v "$PWD/.sentinelgate/flows:/flows" \
  0xp0p3ye/sentinelgate-mitmproxy:latest
```

Wait for the target to answer **through the proxy** before scanning. `docker run -d` returns as
soon as the container is *created*, long before Juice Shop is actually serving; scan too early and
the agents hit a dead target, so every class degrades to `inconclusive`:

```bash
for i in $(seq 1 30); do
  curl -sf -x http://127.0.0.1:8080 http://juice-shop:3000/rest/admin/application-version \
    >/dev/null 2>&1 && break
  sleep 2
done
```

Then write a target config that **matches this bring-up** (a cloud-BYOK config, since a hosted
runner has no local Ollama), and run the **scan** on `--network host` so it can reach both the
proxy's published `127.0.0.1:8080` **and** the cloud LLM, mounting the workspace and the same
flow-log directory and forwarding the BYOK key env var:

```bash
cat > sentinelgate-juiceshop.yml <<'EOF'
target:
  ref: "juice-shop"                            # the container name the proxy reaches on the internal network
  name: "OWASP Juice Shop (CI)"
vuln_classes: [sqli, xss, upload_traversal]    # no rce: this target has no in-scope command-injection surface
llm:
  provider: openai
  api_key_env: SENTINELGATE_OPENAI_API_KEY     # name only; the value is wired from a CI secret
  scope: planning_and_raw_content
  raw_content_tradeoff_acknowledged: true
budget: { max_steps: 80, max_tokens: 220000, max_wall_clock_seconds: 2400 }
confidence_threshold: 0.7
confidence_review_floor: 0.05
EOF

docker run --rm --network host \
  -v "$PWD:/workspace" -w /workspace \
  -v "$PWD/.sentinelgate/flows:/sentinelgate-flows" \
  -e SENTINELGATE_OPENAI_API_KEY \
  -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows \
  0xp0p3ye/sentinelgate:latest \
  scan --config sentinelgate-juiceshop.yml --output-json sentinelgate-evidence.json
```

Notes that trip people up:

- **`SENTINELGATE_FLOWS_ROOT` is the *container-side* path** the scanner sees
  (`/sentinelgate-flows` above), not the host path. The same host directory is mounted at
  `/flows` inside the proxy and at `/sentinelgate-flows` inside the scanner.
- **Without a working flow-log directory, the Verifier has no telemetry to read**, so most
  non-confirmed findings degrade to `inconclusive` with `inconclusive_reason=telemetry_failure`
  rather than a confident `not_exploitable` -- and inconclusive fails the build (exit `2`).
- **`--network host`** is the only scanner networking shape the real reference files use. A
  scanner joined to the `--internal` sandbox network alone could not reach the cloud LLM.
- **The job timeout** must exceed `budget.max_wall_clock_seconds` + ~120s (the CLI's poll
  buffer) + your sandbox bring-up time. A 2400s budget wants a job timeout well above ~45 min.

The complete, working, end-to-end reference (sandbox bring-up + scan + a before/after Juice Shop
scoreboard diff + artifact upload) is
[`evaluation/results/juiceshop-validation-workflow.yml`](../../evaluation/results/juiceshop-validation-workflow.yml).
It is the canonical example every platform page mirrors.

---

## Per-platform guides

| Platform | Guide | Best for / note |
|---|---|---|
| GitHub Actions | [`github-actions.md`](github-actions.md) | GitHub-hosted repos. A composite action ([`action.yml`](../../action.yml)) wraps the `docker run`. Note: that action still hardcodes an unpublished `ghcr.io/...` placeholder image, so today's canonical working example drives the published image with a raw `docker run 0xp0p3ye/sentinelgate:latest`. |
| Jenkins | [`jenkins.md`](jenkins.md) | Self-hosted Jenkins with a Docker-capable agent; scripted or declarative pipeline running the same `docker run`. |
| Argo CD | [`argo-cd.md`](argo-cd.md) | GitOps / Kubernetes promotion gates (PreSync hook or a pre-promotion CI step). Watch build identity: no git checkout by default, so set `image_digest` or forward `$GITHUB_SHA` into the container (`-e GITHUB_SHA`). |
| GitLab CI | [`gitlab-ci.md`](gitlab-ci.md) | GitLab pipelines via a Docker executor or Docker-in-Docker service. |
| Other CI | [`other-ci.md`](other-ci.md) | Any runner that can run a container and stand up the sandbox (CircleCI, Azure Pipelines, Buildkite, Drone, or a bare shell). |

All of these implement the *same* universal contract above; the pages differ only in syntax and
in how each platform exposes secrets, Docker, and a workspace checkout.

---

## BYOK keys

SentinelGate never bakes a key into the image or the config. You bring your own, and you give the
container the **name** of the env var that holds it (the value comes from your platform's secret
store). Three modes:

- **Local (zero-config).** `llm.provider: local` uses an on-box Ollama (`qwen2.5:7b-instruct`)
  with **no key**. This only works on a runner that has Ollama installed; a hosted CI runner does
  not, so hosted runners must use a cloud key below.
- **Cloud, single key.** Set `llm.provider: openai` (or `anthropic`),
  `llm.api_key_env: SENTINELGATE_OPENAI_API_KEY`, and provide that one env var to the container
  (its value wired from a CI secret). The config carries only the **name**.
- **Cloud, rotating pool** (what this project's real validation run uses). A round-robin pool of
  3 Groq keys + 1 NVIDIA NIM key with rate-limit failover. Set `llm.provider: openai` and
  `llm.api_key_env: __SENTINELGATE_SHARED_GROQ_NIM_POOL__` -- a **sentinel name, not a real env
  var**: it tells the client factory to use the pool. Then provide `GROQ_API_1`, `GROQ_API_2`,
  `GROQ_API_3`, and `NVIDIA_NIM_API_KEY` as env vars (names only in the config; values from
  secrets). Groq and NVIDIA NIM are reached as `provider=openai` with a custom `base_url`; they
  are **not** new provider enum values.

Two cloud-mode rules, each with a **different** failure mode if you miss it:

- **The exploit-generation calls are a "raw hostile content" tier.** That tier requires the
  config to carry **both** `scope: planning_and_raw_content` **and**
  `raw_content_tradeoff_acknowledged: true`. A bare `--llm-provider openai` override is **not
  enough** on its own: without those keys the exploit-generation calls still route to **local
  Ollama** (unreachable on a hosted runner) and fail there, so the scan never does real work. This
  does **not** 422 (the requested provider still matches the policy -- only the raw-content tier
  is unmet): the scan is accepted and runs, but with no real exploitation it can only come back
  `inconclusive` (exit `2`). It fails the build closed -- never a silent `pass`.
- **The request provider must match the deployment's guardrail policy, or `POST /scans` is
  rejected with 422 (surfaced as exit `2`).** On the stock image the default policy enables cloud
  opt-in for `provider: openai` only, so `provider: anthropic` is in the CLI enum but is rejected
  against the default policy. Cloud BYOK on the stock image means `openai` (which includes the
  Groq/NIM pool above).

When a cloud scan runs with `scope: planning_and_raw_content`, the CLI prints a disclosure banner
to stderr naming the provider, because raw target responses and retrieved RAG documents will be
sent to it. Only point cloud providers at non-sensitive sandbox targets.

---

## What a passing or failing gate looks like

On completion the CLI writes the JSON evidence report to `--output-json` and prints one summary
line to stdout, in this shape:

```text
SentinelGate: gate_verdict=block scan_id=<uuid> target='OWASP Juice Shop' 4 finding(s) evidence=/path/to/sentinelgate-evidence.json
```

A `block` means the Verifier confirmed at least one exploit from real telemetry. That is the gate
doing its job -- against an intentionally vulnerable target (like Juice Shop), a red gate is the
**expected, correct** outcome, not a broken pipeline.

Be prepared for `inconclusive` (exit `2`) to be **common, and by design** -- it is fail-closed,
not a bug:

- **A dynamic agent's clean result is always marked reviewable**, which keeps this run's verdict
  out of `pass` (a clean dynamic result lands as `inconclusive`, never a silent `pass`). The scan
  **never waits on a human**, so this run's exit code is final either way. A review is recorded
  separately in the dashboard against `(commit_sha|image_digest, finding_id)`, and a later recheck
  there re-derives an *effective* verdict -- it does **not** change the CI exit code that already
  happened.
- **No readable flow-log directory** yields `telemetry_failure`.
- **RAG grounding degrades to none on hosted runners** (it calls a local Ollama embedding
  endpoint that is not present), which is a documented, non-fatal degrade, but it pushes marginal
  findings toward `inconclusive`.
- **Isolation is container-level, not kernel-level.** The report's `sandbox_isolation.level` is
  `container` or `none`, never `kernel`; there is no gVisor/Firecracker/eBPF here. Do not read any
  field as a stronger guarantee than Docker itself provides.

Also request **only the vuln classes the target actually exposes.** Every requested class must
produce at least one finding, and a class whose baseline payload coverage cannot be proven becomes
`inconclusive` rather than a clean `not_exploitable`. The canonical Juice Shop validation config,
for instance, deliberately drops `rce` because that target has no in-scope OS-command-injection
surface.

---

## Where this is verified

This page is grounded in these repo files; read them if you need the normative detail:

- [`cli.py`](../../cli.py) -- the CLI argparse surface and the `{"pass": 0, "block": 1, "inconclusive": 2}` exit-code map (default `2`).
- [`docs/api-contract.md`](../api-contract.md) -- §3 gate-verdict derivation, §4 the exit-code contract.
- [`action.yml`](../../action.yml) -- the GitHub Actions composite wrapper and its inputs/outputs.
- [`.github/sentinelgate.ci.yml`](../../.github/sentinelgate.ci.yml) -- a cloud-BYOK target config.
- [`evaluation/results/juiceshop-validation-workflow.yml`](../../evaluation/results/juiceshop-validation-workflow.yml) -- the canonical end-to-end example.
- [`docker-compose.yml`](../../docker-compose.yml) and [`sandbox/juice-shop/docker-compose.fragment.yml`](../../sandbox/juice-shop/docker-compose.fragment.yml) -- the mitmproxy bridge, the internal networks, and the target.
- [`README.md`](../../README.md) -- "Running the full stack" (the host-native bring-up and the flow-log directory).
