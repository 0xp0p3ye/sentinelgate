# SentinelGate on CircleCI, Azure DevOps, Bitbucket & any container runner

SentinelGate is a **dynamic** application-security gate. Unlike a static scanner such
as [Trivy](https://github.com/aquasecurity/trivy) — which reads a filesystem, image, or
SBOM and matches known CVEs — SentinelGate spins up a team of exploit agents that
**detonate real payloads** (SQLi / XSS / RCE / upload-traversal) against a **live,
running copy** of the target inside a Docker sandbox, and an independent Verifier
confirms exploitability **only from captured telemetry**, never an agent's self-report.
Its model is closer to OWASP ZAP's (DAST) than Trivy's. It does **not** scan your source.

But it ships like Trivy does: **one published container, a CLI, and an exit code.** So:

> **If a platform can run a Docker container and read an exit code, it can run SentinelGate.**

Every CI system below reduces to the same three moves — **stand up the sandbox, run the
scanner container, gate on its exit code** — expressed in that platform's idioms. This
page keeps each short; for the full CLI, config, and exit-code reference see
[`docs/integrations/README.md`](./README.md). First-party platforms have their own pages
([GitHub Actions](./github-actions.md), [GitLab CI](./gitlab-ci.md), [Jenkins](./jenkins.md),
[Argo CD](./argo-cd.md)); this page covers everything else.

---

## The contract every platform shares

**Published images (Docker Hub):**

| Image | Role |
|---|---|
| [`0xp0p3ye/sentinelgate:latest`](https://hub.docker.com/r/0xp0p3ye/sentinelgate) | The scanner. Its entrypoint is the CLI (`python3 /app/cli.py`), so whatever you append to `docker run <image>` is passed straight to the CLI — you append `scan …`. |
| `0xp0p3ye/sentinelgate-mitmproxy:latest` | The egress/telemetry bridge. The **only** network path to the target, and the source of the JSONL evidence the Verifier reads. |

**The exit code *is* the gate:**

| Exit code | `gate_verdict` | CI behaviour |
|---|---|---|
| `0` | `pass` | Build may proceed. |
| `1` | `block` | **Fail the build** (a confirmed exploit). |
| `2` | `inconclusive` | **Fail the build — treat exactly like `1`** (the gate couldn't finish, e.g. telemetry/timeout/budget). |

**The only exit code that may pass a build is `0`.** Everything else blocks — not just `1`
and `2`, but any abnormal termination the exit code can't express cleanly (a `137` OOM
kill, a CLI crash, an image that won't start, an unreachable backend, a report that fails
schema validation). This is fail-closed **by design**. Write every integration so that
**"did this step exit `0`"** is the pass condition — never "did it avoid exit `1`". Never
append `|| true`, and never swallow the exit code.

**Secrets by env-var *name*.** SentinelGate is bring-your-own-key: the config names the
env var that holds the LLM key; the value comes from the platform's secret store at
runtime and never enters the image, the config, or the logs.

**The sandbox must be up first.** Because SentinelGate attacks a *live* target, each job
must, before the scan step, stand up (1) the target on an isolated Docker network with no
published host port, (2) the mitmproxy bridge, and (3) a shared flow-log directory. This
is the real overhead that makes SentinelGate heavier than a static scan.

---

## Prerequisites

- A runner with a **full Docker daemon** that can create Docker networks and use
  `--network host` — i.e. a Linux VM / "machine" runner, not a locked-down
  Docker-in-Docker sidecar (see each platform's notes).
- A **BYOK cloud LLM key**. Hosted runners have no local Ollama, so `llm.provider: local`
  is not an option there.
- Outbound access to Docker Hub for the two images above.

---

## Shared target config — `sentinelgate.yml`

Commit this at your repo root (the scanner reads it from the mounted workspace). Point the
tool at the config, not a blind URL — the Trivy way.

```yaml
target:
  ref: juice-shop                     # resolved against the image's baked-in allowlist (see Limitations)
  name: "OWASP Juice Shop (CI sandbox)"

vuln_classes: [sqli, xss, upload_traversal]
  # rce is omitted here only because Juice Shop has no in-scope OS-command-injection
  # surface; the full default set is [sqli, xss, rce, upload_traversal].

llm:
  provider: openai                    # MUST match the deployed guardrail policy's cloud provider, or POST /scans → 422
  api_key_env: __SENTINELGATE_SHARED_GROQ_NIM_POOL__   # a sentinel NAME (not a real env var): use the shared key pool
  scope: planning_and_raw_content             # required for the cloud exploit-generation path
  raw_content_tradeoff_acknowledged: true     # required whenever scope=planning_and_raw_content

budget: { max_steps: 80, max_tokens: 220000, max_wall_clock_seconds: 1200 }
confidence_threshold: 0.7
confidence_review_floor: 0.05
# dashboard_report_url: http://…     # OPTIONAL — omit to skip posting to the reporting dashboard
```

This mirrors the config the project's own Juice Shop validation run uses
([`evaluation/results/juiceshop-validation-workflow.yml`](../../evaluation/results/juiceshop-validation-workflow.yml)).
The **rotating key pool** (`__SENTINELGATE_SHARED_GROQ_NIM_POOL__`) is reached by providing
`GROQ_API_1`, `GROQ_API_2`, `GROQ_API_3`, and `NVIDIA_NIM_API_KEY` as env vars (names only
in the config; values from your secret store). Groq and NVIDIA NIM are reached *as*
`provider: openai` via custom base URLs — they are not new provider values.

> **Single-key variant.** If your deployment's guardrail policy is configured for one
> OpenAI-compatible key, set `api_key_env: SENTINELGATE_OPENAI_API_KEY` and forward just
> that one var instead. See [`.github/sentinelgate.ci.yml`](../../.github/sentinelgate.ci.yml)
> for that form and [`docs/integrations/README.md`](./README.md) for the full config shape.

---

## CircleCI — `.circleci/config.yml`

Use the **`machine` executor** (a full Linux VM). The `docker` executor with
`setup_remote_docker` does **not** work here: remote Docker can't bind-mount the job's
files, and its host network isn't the job's. Inject secrets with a
[context](https://circleci.com/docs/contexts/); save the report with `store_artifacts`.
This first example is annotated; the others reuse the same body.

```yaml
version: 2.1

jobs:
  sentinelgate-gate:
    machine:
      image: ubuntu-2404:current      # full Docker daemon + host networking
    steps:
      - checkout
      - run:
          name: Stand up the sandbox and run SentinelGate
          no_output_timeout: 45m       # the CLI is silent while it polls a scan; the 10m default would kill it
          command: |
            set -e
            mkdir -p .sentinelgate/flows && chmod 777 .sentinelgate/flows     # mitmproxy writes as uid 1000
            docker network create --internal sentinelgate-sandbox             # isolated: no route out
            docker network create sentinelgate-bridge                         # non-internal: the host can reach the proxy here
            docker run -d --name juice-shop --network sentinelgate-sandbox \
              -e NODE_ENV=unsafe bkimminich/juice-shop:v20.3.0                 # NODE_ENV=unsafe makes in-scope challenges reachable
            docker run -d --name mitmproxy --network sentinelgate-bridge \
              -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
              -v "$PWD/.sentinelgate/flows:/flows" 0xp0p3ye/sentinelgate-mitmproxy:latest
            docker network connect sentinelgate-sandbox mitmproxy             # dual-home the proxy so it can also reach the target
            for i in $(seq 1 45); do \
              docker run --rm --network host curlimages/curl:latest -sf \
                -x http://127.0.0.1:8080 http://juice-shop:3000/rest/admin/application-version >/dev/null 2>&1 && break; \
              [ "$i" = 45 ] && { echo "sandbox never came up"; exit 1; }; sleep 2; \
            done
            set +e                                                            # capture the gate's exit code without aborting the step
            docker run --rm --network host \
              -v "$PWD:/workspace" -w /workspace \
              -v "$PWD/.sentinelgate/flows:/sentinelgate-flows" \
              -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows \
              -e GROQ_API_1 -e GROQ_API_2 -e GROQ_API_3 -e NVIDIA_NIM_API_KEY \
              0xp0p3ye/sentinelgate:latest \
              scan --config sentinelgate.yml --output-json sentinelgate-evidence.json
            echo $? > .sentinelgate/exit_code
            set -e
      - store_artifacts:
          path: sentinelgate-evidence.json
      - run:
          name: Enforce the gate (only exit 0 passes)
          command: '[ "$(cat .sentinelgate/exit_code 2>/dev/null)" = "0" ] || { echo "SentinelGate blocked the build"; exit 1; }'

workflows:
  security-gate:
    jobs:
      - sentinelgate-gate:
          context: sentinelgate        # holds GROQ_API_1/2/3 + NVIDIA_NIM_API_KEY (Org Settings → Contexts)
```

The **capture → upload → enforce** shape (write the exit code to a file, save the
artifact, then fail in a separate step) keeps the evidence report even when the gate
blocks, and sidesteps each platform's "are artifacts kept from a failed step" ambiguity.

---

## Azure DevOps Pipelines — `azure-pipelines.yml`

Run plain `bash` steps on a Microsoft-hosted Linux agent (it has a full Docker daemon).
Pipeline **secret variables are not exported to the shell automatically** — map each one
in the step's `env:` block. Save the report with `PublishBuildArtifacts`.

```yaml
trigger:
  branches: { include: [main] }

pool:
  vmImage: ubuntu-latest

jobs:
  - job: sentinelgate_gate
    timeoutInMinutes: 70               # hosted default is 60 min; the 2400 s (40 min) product-default budget + image pulls + sandbox boot can approach it
    steps:
      - checkout: self
      - bash: |
          set -e
          mkdir -p .sentinelgate/flows && chmod 777 .sentinelgate/flows
          docker network create --internal sentinelgate-sandbox
          docker network create sentinelgate-bridge
          docker run -d --name juice-shop --network sentinelgate-sandbox -e NODE_ENV=unsafe bkimminich/juice-shop:v20.3.0
          docker run -d --name mitmproxy --network sentinelgate-bridge -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 -v "$PWD/.sentinelgate/flows:/flows" 0xp0p3ye/sentinelgate-mitmproxy:latest
          docker network connect sentinelgate-sandbox mitmproxy
          for i in $(seq 1 45); do docker run --rm --network host curlimages/curl:latest -sf -x http://127.0.0.1:8080 http://juice-shop:3000/rest/admin/application-version >/dev/null 2>&1 && break; [ "$i" = 45 ] && { echo "sandbox never came up"; exit 1; }; sleep 2; done
          set +e
          docker run --rm --network host -v "$PWD:/workspace" -w /workspace -v "$PWD/.sentinelgate/flows:/sentinelgate-flows" -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows -e GROQ_API_1 -e GROQ_API_2 -e GROQ_API_3 -e NVIDIA_NIM_API_KEY 0xp0p3ye/sentinelgate:latest scan --config sentinelgate.yml --output-json sentinelgate-evidence.json
          echo $? > .sentinelgate/exit_code
          set -e
        displayName: Stand up the sandbox and run SentinelGate
        env:                            # secret variables must be mapped in explicitly
          GROQ_API_1: $(GROQ_API_1)
          GROQ_API_2: $(GROQ_API_2)
          GROQ_API_3: $(GROQ_API_3)
          NVIDIA_NIM_API_KEY: $(NVIDIA_NIM_API_KEY)
      - task: PublishBuildArtifacts@1
        condition: always()
        inputs:
          PathtoPublish: sentinelgate-evidence.json
          ArtifactName: sentinelgate-evidence
      - bash: '[ "$(cat .sentinelgate/exit_code 2>/dev/null)" = "0" ] || { echo "SentinelGate blocked the build"; exit 1; }'
        displayName: Enforce the gate (only exit 0 passes)
```

Define `GROQ_API_1/2/3` and `NVIDIA_NIM_API_KEY` as secret pipeline variables (or in a
variable group). `condition: always()` publishes the evidence even though the gate step
will have the job end red.

---

## Bitbucket Pipelines — `bitbucket-pipelines.yml`

Request a Docker daemon with `services: [docker]`. Secured **repository / workspace
variables** are exposed to the step as env vars automatically, so `-e NAME` forwards them.

```yaml
image: atlassian/default-image:4

definitions:
  services:
    docker:
      memory: 3072                      # the default 1024 MB can't hold Juice Shop (768 MB) + mitmproxy + the scanner

pipelines:
  branches:
    main:
      - step:
          name: SentinelGate scan
          size: 2x                      # more step-memory headroom for the live sandbox
          services: [docker]
          script:
            - mkdir -p .sentinelgate/flows && chmod 777 .sentinelgate/flows    # build container runs as root; no sudo needed
            - docker network create --internal sentinelgate-sandbox
            - docker network create sentinelgate-bridge
            - docker run -d --name juice-shop --network sentinelgate-sandbox -e NODE_ENV=unsafe bkimminich/juice-shop:v20.3.0
            - docker run -d --name mitmproxy --network sentinelgate-bridge -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 -v "$BITBUCKET_CLONE_DIR/.sentinelgate/flows:/flows" 0xp0p3ye/sentinelgate-mitmproxy:latest
            - docker network connect sentinelgate-sandbox mitmproxy
            - for i in $(seq 1 45); do docker run --rm --network host curlimages/curl:latest -sf -x http://127.0.0.1:8080 http://juice-shop:3000/rest/admin/application-version >/dev/null 2>&1 && break; [ "$i" = 45 ] && { echo "sandbox never came up"; exit 1; }; sleep 2; done
            - set +e; docker run --rm --network host -v "$BITBUCKET_CLONE_DIR:/workspace" -w /workspace -v "$BITBUCKET_CLONE_DIR/.sentinelgate/flows:/sentinelgate-flows" -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows -e GROQ_API_1 -e GROQ_API_2 -e GROQ_API_3 -e NVIDIA_NIM_API_KEY 0xp0p3ye/sentinelgate:latest scan --config sentinelgate.yml --output-json sentinelgate-evidence.json; echo $? > sentinelgate-exit-code; set -e
          artifacts:                     # the exit code crosses steps as an artifact — keep it at the clone root, not in a dot-dir
            - sentinelgate-evidence.json
            - sentinelgate-exit-code
      - step:
          name: Enforce the gate (only exit 0 passes)
          script:
            - '[ "$(cat sentinelgate-exit-code 2>/dev/null)" = "0" ] || { echo "SentinelGate blocked the build"; exit 1; }'
```

**Bitbucket Cloud caveats (read before relying on this):**

- **Bind mounts must live under `$BITBUCKET_CLONE_DIR`** — the cloud Docker service rejects
  `-v` sources anywhere else. Keeping `.sentinelgate/flows` and the workspace mount under
  the clone dir (as above) satisfies this.
- The cloud service also blocks `--privileged`, `--mount`, `--cap-add`, `--device`,
  `--security-opt` and similar (none are used here). `--network host` is **not** on the
  documented block list but is **not guaranteed** on the hosted service.
- If the hosted Docker service rejects `--network host`, or the live sandbox exceeds its
  memory ceiling, run this on a **self-hosted Linux runner** (where these restrictions do
  not apply) or on
  [Runtime v3](https://support.atlassian.com/bitbucket-cloud/docs/enable-and-use-runtime-v3/).
  That is the reliable way to host SentinelGate's sandbox on Bitbucket.

---

## Generic — any container runner (Travis, Drone, Woodpecker, Buildkite, cron, …)

The lowest common denominator: a shell script that stands up the sandbox, runs the
scanner, and **fails on any non-zero exit**. Export the key names from your runner's secret
store first; save `sentinelgate-evidence.json` however that runner collects artifacts.

```sh
#!/usr/bin/env sh
set -e
# Secrets come from the runner's secret store, as env vars (names only, never hard-coded):
#   GROQ_API_1  GROQ_API_2  GROQ_API_3  NVIDIA_NIM_API_KEY

mkdir -p .sentinelgate/flows && chmod 777 .sentinelgate/flows
docker network create --internal sentinelgate-sandbox
docker network create sentinelgate-bridge
docker run -d --name juice-shop --network sentinelgate-sandbox -e NODE_ENV=unsafe bkimminich/juice-shop:v20.3.0
docker run -d --name mitmproxy --network sentinelgate-bridge \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
  -v "$PWD/.sentinelgate/flows:/flows" 0xp0p3ye/sentinelgate-mitmproxy:latest
docker network connect sentinelgate-sandbox mitmproxy
for i in $(seq 1 45); do
  docker run --rm --network host curlimages/curl:latest -sf \
    -x http://127.0.0.1:8080 http://juice-shop:3000/rest/admin/application-version >/dev/null 2>&1 && break
  [ "$i" = 45 ] && { echo "sandbox never came up"; exit 1; }
  sleep 2
done

# The gate. Do NOT append `|| true`, and do NOT swallow the exit code.
docker run --rm --network host \
  -v "$PWD:/workspace" -w /workspace \
  -v "$PWD/.sentinelgate/flows:/sentinelgate-flows" \
  -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows \
  -e GROQ_API_1 -e GROQ_API_2 -e GROQ_API_3 -e NVIDIA_NIM_API_KEY \
  0xp0p3ye/sentinelgate:latest \
  scan --config sentinelgate.yml --output-json sentinelgate-evidence.json
# `set -e` makes a non-zero exit (1 block, 2 inconclusive, 137 OOM, …) fail the script here,
# which fails the build. To keep the report when the gate blocks, use the capture → save →
# `exit "$code"` shape from the CircleCI/Bitbucket examples above instead of a bare run.
```

That is the whole contract: a `docker run` whose exit code is the verdict. On a
persistent/self-hosted runner, tear down between runs
(`docker rm -f juice-shop mitmproxy; docker network rm sentinelgate-sandbox sentinelgate-bridge`).

---

## What a failing gate looks like

The scanner prints one structured line to **stdout** on a completed run
(`target` is shown quoted):

```text
SentinelGate: gate_verdict=block scan_id=4b1c… target='OWASP Juice Shop (CI sandbox)' 3 finding(s) evidence=sentinelgate-evidence.json
```

- **`gate_verdict=pass`** → exit `0`. Build proceeds.
- **`gate_verdict=block`** → exit `1`. At least one `confirmed_exploitable` finding
  (telemetry-backed). Build fails.
- **`gate_verdict=inconclusive`** → exit `2`. The report carries an `inconclusive_reason`
  (`telemetry_failure`, `timeout`, `budget_exhausted`, `coverage_not_proven`,
  `awaiting_human_review`, `sandbox_failure`, or `internal_error`). The gate couldn't
  prove the build safe, so it **blocks — same as `block`**.

A rejected request or a crash prints to **stderr** and exits `2` — for example a config
the policy won't accept:

```text
sentinelgate: POST /scans was rejected: 422 …        # provider/scope/ack mismatch
sentinelgate: POST /scans was rejected: 404 …        # target.ref not in the allowlist
sentinelgate: unexpected error: <ErrorType>: <message>
```

In every non-`0` case the build fails. That is the gate working, not the pipeline
breaking.

---

## Limitations & honest notes

- **Sandbox overhead is real.** Where a static scanner finishes in seconds, SentinelGate
  stands up a live target plus a proxy and detonates payloads against it — minutes,
  several containers, and a full Docker daemon. Size the runner timeout around
  `budget.max_wall_clock_seconds` (the product default is 2400 s / 40 min) plus image
  pulls and sandbox boot.
- **The published image scans only its two bundled demo targets.** The target allowlist is
  baked into the image (from `guardrails/default_config.json`) and contains exactly
  `juice-shop` (`http://juice-shop:3000`) and `dvwa` (`http://dvwa:80`). A `target.ref`
  that doesn't resolve to one of those is rejected with `404` at `POST /scans` → exit `2`.
  Scanning your own application requires a deployment whose guardrail-policy allowlist
  includes it; that is out of scope for this page. (The mitmproxy image already carries the
  matching allowlist, so nothing extra is mounted.)
- **Networking is Linux-runner-shaped and needs a real Docker daemon.** The proxy must be
  **dual-homed** — on a non-internal bridge network the host can reach *and* on the
  internal sandbox network so it can reach the target. A single `--internal` network with a
  published port is **not reachable from the scanner** (verified); that is why the examples
  create two networks and `docker network connect` the proxy to the second. Restricted
  Docker-in-Docker services (Bitbucket Cloud) and Docker Desktop on macOS handle host
  networking and published ports differently — use a Linux VM / "machine" runner or a
  self-hosted runner.
- **Flow-log telemetry can silently degrade.** The `.sentinelgate/flows` directory must be
  writable by uid 1000 *before* first use (`chmod 777`, or `sudo chown 1000:1000` where
  sudo exists), or mitmproxy crash-loops; without it, non-confirmed findings land as
  `inconclusive_reason=telemetry_failure` rather than a clean result. The scanner reads the
  logs from the container-side path given in `SENTINELGATE_FLOWS_ROOT`.
- **Hosted runners have no local Ollama**, so `llm.provider: local` won't work there — use
  a cloud BYOK key. The published image's default policy enables cloud opt-in only for
  `provider: openai` with `scope: planning_and_raw_content` and
  `raw_content_tradeoff_acknowledged: true`. A request whose provider doesn't match (e.g.
  `anthropic`), or that omits the scope/ack for the raw-content tier, is rejected `422` →
  exit `2`.
- **Build identity is required.** The scanner resolves it from `$GITHUB_SHA`, else
  `git rev-parse HEAD` in the mounted workspace (the image ships git and marks the mount
  safe), else `image_digest:` in the config. A checkout without a usable `.git` must set
  one of these, or the scan exits `2`.

<!--
Grounded against the real code/images at authoring time: cli.py (argparse surface +
_EXIT_CODES), action.yml, docs/api-contract.md §3–§4, .github/sentinelgate.ci.yml,
.github/workflows/ci-cd.yml, evaluation/results/juiceshop-validation-workflow.yml,
docker-compose.yml, sandbox/juice-shop/docker-compose.fragment.yml,
guardrails/default_config.json (allowlist + cloud_opt_in), guardrails/llm_routing.py.
Image behaviour (entrypoint, exit 2 on bad args, allowlist, dual-homed proxy
reachability) was verified by running 0xp0p3ye/sentinelgate:latest and
0xp0p3ye/sentinelgate-mitmproxy:latest directly.
-->
