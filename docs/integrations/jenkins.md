# Jenkins

SentinelGate is a **dynamic** web-application security gate. Unlike a static
scanner (Trivy scanning a filesystem, image, or SBOM for known-CVE matches), it
behaves like a DAST tool (closer to OWASP ZAP): it stands up a team of specialist
exploit agents that **detonate real payloads** (SQLi / XSS / RCE / upload
traversal) against a **live, running copy of your target app** inside a Docker
sandbox, and an independent Verifier confirms exploitability **only from real
captured telemetry** — never from an agent's own self-report. It needs the target
running; it does not read your source tree.

It ships Trivy-style — a single published container image plus a CLI and an exit
code — so **there is no bespoke Jenkins plugin**. You wire it in exactly the way
Trivy's own Jenkins docs do: run the container from an `sh` step and gate on its
exit code. This page is only the Jenkins-specific glue (sandbox bring-up, the
pipeline, credentials, teardown). For the full CLI/flag/config/exit-code reference
shared by every integration, see [`docs/integrations/README.md`](./README.md).

## How the gate decides pass/fail

The CLI maps its `gate_verdict` straight onto an exit code
([`docs/api-contract.md`](../api-contract.md) §4):

| Exit code | `gate_verdict` | CI behavior |
|---|---|---|
| `0` | `pass` | Build may proceed. |
| `1` | `block` | Fail the build. |
| `2` | `inconclusive` | **Fail the build — treat exactly like `1`.** |

**The only exit code that may pass a build is `0`.** Everything else blocks — not
just `1` and `2`, but any abnormal termination the exit code can't express cleanly
(an OOM kill `137`, a CLI crash, an image that won't start, an unreachable backend,
or an evidence report that fails schema validation). This is fail-closed **by
design**. In Jenkins that means:

- Gate on **"did this step exit `0`"**, never on "did it avoid exit `1`". Testing
  `code != 1` would let an inconclusive run (`2`) or a crash slip through.
- **Never** append `|| true`, and **never** pipe the scan through `tee`/`grep`.
  Jenkins' `sh` is usually `dash` (no `pipefail`), so a pipe replaces the scanner's
  exit code with the last pipe stage's — silently converting a block into a pass.
  `|| true` is acceptable only on teardown/pre-clean, never on the scan itself.
- `sh(returnStatus: true)` does **not** fail the build on its own — you must follow
  it with an explicit `error(...)`. Likewise avoid `catchError`, `unstable`, and
  `continue-on-error`-style patterns around the scan step.

## Prerequisites

- A **Linux Jenkins agent with Docker** (the agent's own `docker` CLI talking to a
  local daemon, or docker-in-docker / a mounted docker socket — see
  [Docker-in-Docker](#docker-in-docker--agent-realities) below). SentinelGate stands
  up containers and attacks a live target; it cannot run on the controller's
  built-in node without a Docker-capable executor.
- **`git`, `curl`, and `python3` on the agent.** The pipeline resolves the commit
  SHA (`git`), waits for the target through the proxy (`curl`), and reads the verdict
  from the report for the log line (`python3`).
- The published images (Docker Hub):
  - `0xp0p3ye/sentinelgate:latest` — the scanner (entrypoint `python3 /app/cli.py`,
    so whatever you append after the image name is passed to the CLI).
  - `0xp0p3ye/sentinelgate-mitmproxy:latest` — the egress/telemetry bridge.
- A **BYOK cloud LLM key** stored as a Jenkins credential. A CI agent has no local
  Ollama, so the zero-config `provider: local` path is not available here — you must
  use a cloud key (OpenAI/Anthropic, or a Groq/NVIDIA-NIM pool).
- **Loopback TCP `8080` free on the agent's Docker host.** The scanner reaches the
  proxy at a hardcoded `http://localhost:8080` (`agents/base.py`), so the sandbox
  publishes mitmproxy on `127.0.0.1:8080`. `8080` is **also Jenkins' own default
  port** — do not run this on a host/agent already serving Jenkins on `8080`. Use a
  dedicated agent.

## The sandbox (why this is heavier than a static scanner)

Because SentinelGate attacks a *live* target, the pipeline must stand up three
things **before** the scan step — this is the real operational cost versus a
filesystem scan, and it takes minutes, not seconds:

1. **The target app**, on an `--internal` Docker network with **no published host
   port**. The only path in is the proxy.
2. **The mitmproxy bridge**, published on `127.0.0.1:8080`. It is the *sole* network
   path to the target **and** it logs every proxied request/response as the JSONL
   evidence the Verifier reads.
3. **A shared flow-log directory**, bind-mounted into both the proxy (`/flows`) and
   the scanner (`/sentinelgate-flows`). On Linux/CI it must be **writable by uid
   1000 before first use** or the proxy container exits (fail-closed). Hand it over
   with `sudo chown 1000:1000`, or — on a locked-down agent with no passwordless
   `sudo` — `chmod 777` it (the directory only ever holds disposable sandbox
   telemetry). Point the scanner at it with the `SENTINELGATE_FLOWS_ROOT` env var set
   to the **container-side** path (`/sentinelgate-flows`), not the host path. Without
   a correctly-owned flows dir, non-confirmed findings degrade to
   `inconclusive_reason=telemetry_failure`.

## Target config

Commit a `sentinelgate.jenkins.yml` to the repo (or write it in a step). This is the
only place scan parameters live — the pipeline supplies nothing via a UI. It points
at the bundled OWASP Juice Shop target the proxy's allowlist already knows:

```yaml
# sentinelgate.jenkins.yml
target:
  ref: "juice-shop"                     # a target id the proxy's allowlist knows
                                        # (here, the running container's name)
  name: "OWASP Juice Shop (Jenkins gate)"

vuln_classes:                           # all of: sqli, xss, rce, upload_traversal
  - sqli
  - xss
  - upload_traversal
  # rce omitted for Juice Shop (no in-scope OS-command-injection surface); a
  # different target would set its own classes.

llm:
  provider: openai                      # MUST match the deployed guardrail policy's
                                        # configured cloud provider, or POST /scans
                                        # is rejected 422 -> exit 2.
  api_key_env: SENTINELGATE_OPENAI_API_KEY   # the NAME of the env var only; the key
                                             # value comes from a Jenkins credential.
  scope: planning_and_raw_content       # required for the cloud exploit-generation
  raw_content_tradeoff_acknowledged: true    # path (the "raw_hostile_content" tier).

budget:
  max_steps: 80
  max_tokens: 220000
  max_wall_clock_seconds: 1200

confidence_threshold: 0.7
confidence_review_floor: 0.05
# dashboard_report_url: http://...      # optional; omit to skip posting a report.
```

> **Why both `scope` and the acknowledgement?** The exploit-generation LLM calls are
> the "raw_hostile_content" tier, which requires the request config to carry **both**
> `scope: planning_and_raw_content` **and** `raw_content_tradeoff_acknowledged: true`.
> A bare `--llm-provider openai` override alone is **not** enough — a config that
> doesn't satisfy that tier routes exploit generation back to local Ollama, which a
> CI agent can't reach. See [`docs/integrations/README.md`](./README.md) for the
> shared BYOK reference.

## Declarative Pipeline (`Jenkinsfile`)

```groovy
pipeline {
  // Dedicated Linux agent with Docker. SentinelGate publishes its proxy on the
  // agent's loopback 8080 and uses fixed container names -- keep it off the
  // controller and off any agent already serving Jenkins on 8080.
  agent { label 'linux && docker' }

  options {
    // Fixed container names + the fixed 8080 proxy port: two of these on one agent
    // would collide. Serialize them.
    disableConcurrentBuilds()
    // budget.max_wall_clock_seconds (1200s) + cli.py's 120s poll buffer + first-run
    // image pulls + sandbox bring-up/teardown. Generous, not minimal.
    timeout(time: 35, unit: 'MINUTES')
  }

  environment {
    SG_IMAGE     = '0xp0p3ye/sentinelgate:latest'
    MITM_IMAGE   = '0xp0p3ye/sentinelgate-mitmproxy:latest'
    TARGET_IMAGE = 'bkimminich/juice-shop:v20.3.0'
    SANDBOX_NET  = 'sentinelgate-sandbox-juice'
    FLOWS_ROOT   = "${WORKSPACE}/.sentinelgate/flows"
    EVIDENCE     = 'sentinelgate-evidence.json'
    // A "Secret text" credential -> this env var. The VALUE lives only in the
    // agent's shell env; the config file and `docker run` only ever see the NAME.
    SENTINELGATE_OPENAI_API_KEY = credentials('sentinelgate-openai-key')
  }

  stages {
    stage('Stand up the sandbox') {
      steps {
        // Triple-single-quote: no Groovy interpolation, so $VARS resolve in the
        // shell and the secret is never baked into the script text.
        sh '''
          set -eu

          # Pre-clean: an aborted previous build can skip post{} and leave these
          # behind, failing "name already in use" here. || true: cleanup only.
          docker rm -f juice-shop mitmproxy >/dev/null 2>&1 || true
          docker network rm "$SANDBOX_NET" >/dev/null 2>&1 || true

          # Flow-log dir the proxy writes JSONL evidence (and a bodies/ subdir) into.
          # mitmproxy runs as uid 1000 and fails CLOSED (whole container exits) if it
          # can't write here. A previous run can leave this dir owned by uid 1000 or
          # root -- which the Jenkins user can neither rm nor re-chown correctly -- so
          # wipe it via a root container, then recreate it fresh and hand it to uid
          # 1000 BEFORE first use. No passwordless sudo on this agent? Replace the
          # chown with:  chmod 777 "$FLOWS_ROOT"
          if [ -d "$FLOWS_ROOT" ]; then
            docker run --rm --entrypoint rm -v "$WORKSPACE/.sentinelgate:/s" \
              "$SG_IMAGE" -rf /s/flows >/dev/null 2>&1 || true
          fi
          mkdir -p "$FLOWS_ROOT"
          sudo chown 1000:1000 "$FLOWS_ROOT"

          # Internal network: the target has NO published host port; the proxy is
          # the only way in or out.
          docker network create --internal "$SANDBOX_NET"

          # The live target. NODE_ENV=unsafe disables Juice Shop's safetyMode so
          # its in-scope challenges are reachable in a container.
          docker run -d --name juice-shop --network "$SANDBOX_NET" \
            -e NODE_ENV=unsafe "$TARGET_IMAGE"

          # The mitmproxy egress bridge: the SOLE path to the target AND the source
          # of the JSONL telemetry the Verifier reads. 8080 = proxy, 8081 = flow API.
          # Bind-mount the SAME host dir the scanner will read from.
          docker run -d --name mitmproxy --network "$SANDBOX_NET" \
            -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
            -v "$FLOWS_ROOT:/flows" "$MITM_IMAGE"

          # Wait until the target answers THROUGH the proxy before scanning. Fail
          # fast (and dump the proxy's logs) if it never does -- e.g. mitmproxy
          # crashed on an unwritable flows dir -- rather than scanning a dead proxy.
          echo "Waiting for the target to answer through the proxy..."
          ready=0
          for i in $(seq 1 30); do
            if curl -sf -x http://127.0.0.1:8080 \
                 http://juice-shop:3000/rest/admin/application-version >/dev/null 2>&1; then
              echo "target reachable through the proxy (attempt $i)"; ready=1; break
            fi
            sleep 2
          done
          if [ "$ready" -ne 1 ]; then
            echo "ERROR: target never answered through the proxy within 60s -- mitmproxy logs:" >&2
            docker logs mitmproxy || true
            exit 1
          fi
        '''
      }
    }

    stage('SentinelGate gate') {
      steps {
        script {
          // returnStatus:true captures the exit code WITHOUT the sh step throwing,
          // so we can read the verdict and still archive evidence -- but we MUST
          // act on the code ourselves (below), or a non-pass slips through.
          // No `| tee`, no `| grep`, no `|| true` on this command.
          int code = sh(returnStatus: true, script: '''
            set -eu

            # cli.py reads $GITHUB_SHA (then falls back to `git rev-parse HEAD`).
            # Jenkins doesn't set it, so provide it from the checkout on the agent.
            export GITHUB_SHA="$(git rev-parse HEAD)"

            # --network host so the container's hardcoded proxy target
            # (http://localhost:8080) reaches the proxy published above.
            # -e NAME forwards the value already in this shell's env, by NAME only.
            # SENTINELGATE_FLOWS_ROOT is the CONTAINER-side path of the flows mount.
            docker run --rm --network host \
              -v "$PWD:/workspace" -w /workspace \
              -v "$FLOWS_ROOT:/sentinelgate-flows" \
              -e SENTINELGATE_OPENAI_API_KEY \
              -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows \
              -e GITHUB_SHA \
              "$SG_IMAGE" \
              scan --config sentinelgate.jenkins.yml --output-json "$EVIDENCE"
          ''')

          // Verdict is for the log/message only -- the real gate is `code`. If the
          // report is missing/unparseable, we still fail on a non-zero `code`.
          String verdict = 'inconclusive'
          if (fileExists(env.EVIDENCE)) {
            try {
              verdict = sh(returnStdout: true, script: '''
                python3 -c "import json, os; print(json.load(open(os.environ['EVIDENCE'])).get('gate_verdict', 'inconclusive'))"
              ''').trim()
            } catch (ignored) {
              // python3 missing or report unparseable: keep 'inconclusive' for the
              // message only. The real gate is `code` below, never this string, so a
              // bad read must not turn an exit-0 pass into a red build.
            }
          }
          echo "SentinelGate gate_verdict=${verdict} exit_code=${code}"

          // THE GATE. Only exit 0 may pass -- 1 (block), 2 (inconclusive) and any
          // other termination (137 OOM, crash, image won't start) all fail here.
          // Never special-case 1; never test "code != 1".
          if (code != 0) {
            error("SentinelGate blocked the build: gate_verdict=${verdict}, exit=${code}. See archived ${EVIDENCE}.")
          }
        }
      }
    }
  }

  post {
    always {
      // Archive the evidence FIRST. It lives in the workspace; teardown won't touch
      // it, but archive before anything that could fail.
      archiveArtifacts artifacts: "${EVIDENCE}", allowEmptyArchive: true, fingerprint: true

      // Tear the sandbox down whatever happened. || true: never let teardown turn a
      // pass into a failure.
      sh '''
        docker rm -f juice-shop mitmproxy >/dev/null 2>&1 || true
        docker network rm "$SANDBOX_NET" >/dev/null 2>&1 || true
      '''

      // The scanner runs as ROOT and writes agent_traces/ + the evidence JSON into
      // the workspace as root. Reset ownership so the next build's workspace clean
      // (which runs as the Jenkins user) can delete them. Reuses the already-pulled
      // image via --entrypoint; || true keeps teardown non-fatal.
      sh 'docker run --rm --entrypoint chown -v "$PWD:/w" -w /w "$SG_IMAGE" -R "$(id -u):$(id -g)" . >/dev/null 2>&1 || true'
    }
  }
}
```

If you don't need to read the verdict for the log, the whole gate collapses to the
"natural fail" form — a bare `sh` whose non-zero exit fails the stage on its own:

```groovy
// Equivalent gate, minus the verdict message. No returnStatus, no error() needed:
// the scanner's own non-zero exit fails this step (and the build) directly.
sh '''
  set -eu
  export GITHUB_SHA="$(git rev-parse HEAD)"
  docker run --rm --network host \
    -v "$PWD:/workspace" -w /workspace \
    -v "$FLOWS_ROOT:/sentinelgate-flows" \
    -e SENTINELGATE_OPENAI_API_KEY \
    -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows \
    -e GITHUB_SHA \
    "$SG_IMAGE" \
    scan --config sentinelgate.jenkins.yml --output-json "$EVIDENCE"
'''
```

## Scripted Pipeline variant

Same contract, Scripted syntax. `withEnv` keeps the `sh` blocks single-quoted (no
interpolation); `withCredentials` binds the key by name; `try/finally` guarantees
teardown. The gate is still "capture the exit code, then `error()` on anything but
`0`".

```groovy
node('linux && docker') {
  withEnv([
    'SG_IMAGE=0xp0p3ye/sentinelgate:latest',
    'MITM_IMAGE=0xp0p3ye/sentinelgate-mitmproxy:latest',
    'TARGET_IMAGE=bkimminich/juice-shop:v20.3.0',
    'SANDBOX_NET=sentinelgate-sandbox-juice',
    "FLOWS_ROOT=${env.WORKSPACE}/.sentinelgate/flows",
    'EVIDENCE=sentinelgate-evidence.json',
  ]) {
    try {
      checkout scm

      sh '''
        set -eu
        docker rm -f juice-shop mitmproxy >/dev/null 2>&1 || true
        docker network rm "$SANDBOX_NET" >/dev/null 2>&1 || true
        # Wipe a prior run's flows dir via a root container (it may be uid-1000/root
        # owned, so the Jenkins user can't), then recreate it fresh for uid 1000.
        # No passwordless sudo? Replace the chown with:  chmod 777 "$FLOWS_ROOT"
        [ -d "$FLOWS_ROOT" ] && docker run --rm --entrypoint rm -v "$WORKSPACE/.sentinelgate:/s" "$SG_IMAGE" -rf /s/flows >/dev/null 2>&1 || true
        mkdir -p "$FLOWS_ROOT"; sudo chown 1000:1000 "$FLOWS_ROOT"
        docker network create --internal "$SANDBOX_NET"
        docker run -d --name juice-shop --network "$SANDBOX_NET" -e NODE_ENV=unsafe "$TARGET_IMAGE"
        docker run -d --name mitmproxy --network "$SANDBOX_NET" \
          -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 -v "$FLOWS_ROOT:/flows" "$MITM_IMAGE"
        ready=0
        for i in $(seq 1 30); do
          curl -sf -x http://127.0.0.1:8080 http://juice-shop:3000/rest/admin/application-version >/dev/null 2>&1 && { ready=1; break; }
          sleep 2
        done
        [ "$ready" -eq 1 ] || { echo "ERROR: target never answered through the proxy" >&2; docker logs mitmproxy || true; exit 1; }
      '''

      // Secret text credential -> env var; forwarded into the container by NAME only.
      withCredentials([string(credentialsId: 'sentinelgate-openai-key',
                              variable: 'SENTINELGATE_OPENAI_API_KEY')]) {
        int code = sh(returnStatus: true, script: '''
          set -eu
          export GITHUB_SHA="$(git rev-parse HEAD)"
          docker run --rm --network host \
            -v "$PWD:/workspace" -w /workspace \
            -v "$FLOWS_ROOT:/sentinelgate-flows" \
            -e SENTINELGATE_OPENAI_API_KEY \
            -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows \
            -e GITHUB_SHA \
            "$SG_IMAGE" \
            scan --config sentinelgate.jenkins.yml --output-json "$EVIDENCE"
        ''')
        // Only exit 0 passes -- 1, 2, and any crash all fail. returnStatus WITHOUT
        // this error() would silently pass the build.
        if (code != 0) {
          error("SentinelGate gate failed: exit ${code} (0=pass, 1=block, 2=inconclusive, else crash/OOM).")
        }
      }
    } finally {
      archiveArtifacts artifacts: 'sentinelgate-evidence.json', allowEmptyArchive: true
      sh '''
        docker rm -f juice-shop mitmproxy >/dev/null 2>&1 || true
        docker network rm "$SANDBOX_NET" >/dev/null 2>&1 || true
        # Reset ownership of root-written agent_traces/ + evidence so the next build
        # can clean the workspace (the flows dir is wiped in pre-clean regardless).
        docker run --rm --entrypoint chown -v "$PWD:/w" -w /w "$SG_IMAGE" -R "$(id -u):$(id -g)" . >/dev/null 2>&1 || true
      '''
    }
  }
}
```

## BYOK secret injection

The config file and `docker run` only ever carry the **name** of the env var
(`api_key_env` / `-e NAME`); the **value** comes from the Jenkins credential store
and is forwarded by name into the container. Keep `sh` blocks **single-quoted** so
Groovy never interpolates the secret into the script text (double-quote
interpolation leaks it into the build log and triggers Jenkins' own warning).

- **Create** a *Secret text* credential (e.g. id `sentinelgate-openai-key`).
- **Declarative:** `environment { SENTINELGATE_OPENAI_API_KEY = credentials('sentinelgate-openai-key') }`.
- **Scripted:** wrap the scan in `withCredentials([string(credentialsId: 'sentinelgate-openai-key', variable: 'SENTINELGATE_OPENAI_API_KEY')]) { ... }`.
- In both cases the container gets it via a name-only `-e SENTINELGATE_OPENAI_API_KEY`,
  and `api_key_env: SENTINELGATE_OPENAI_API_KEY` in the config tells the CLI which
  env var to read.

**Rotating key pool** (round-robin of 3 Groq keys + 1 NVIDIA-NIM key): set
`api_key_env: __SENTINELGATE_SHARED_GROQ_NIM_POOL__` (a sentinel name that selects
the pool — not a real env var), create four *Secret text* credentials, and forward
all four by name:

```groovy
-e GROQ_API_1 -e GROQ_API_2 -e GROQ_API_3 -e NVIDIA_NIM_API_KEY
```

Groq / NVIDIA-NIM are reached as `provider: openai` with a custom base URL — they are
not new provider values.

## What a failing gate looks like

A `block` verdict (a confirmed, telemetry-backed exploit) exits `1`:

```text
SentinelGate: gate_verdict=block scan_id=5f3c... target='OWASP Juice Shop (Jenkins gate)' 3 finding(s) evidence=sentinelgate-evidence.json
SentinelGate gate_verdict=block exit_code=1
ERROR: SentinelGate blocked the build: gate_verdict=block, exit=1. See archived sentinelgate-evidence.json.
Finished: FAILURE
```

An `inconclusive` verdict exits `2` and fails **exactly the same way**, for either of
two reasons. The gate couldn't finish — a telemetry failure, an unreachable backend, a
`422` from a provider/policy mismatch, or a report that failed schema validation. *Or*
the scan finished but couldn't reach a clean pass — a class whose baseline coverage
couldn't be proven (`inconclusive_reason=coverage_not_proven`), or a finding held for
human review (`awaiting_human_review`). Against an intentionally vulnerable target like
Juice Shop, `block` or `inconclusive` is the expected result, not a broken
pipeline. That is the point of a distinct `2`: you can see *why* the build was blocked
without changing what Jenkins does about it. When the scan ran far enough to fetch a
report it is archived as `sentinelgate-evidence.json`; for a `422`, an unreachable
backend, or a crash there is **no** report, and the exit code alone gates (which is why
the archive step uses `allowEmptyArchive: true`).

## Docker-in-Docker & agent realities

- **One daemon.** Every `docker` command (sandbox bring-up, scan, teardown) must hit
  the **same** daemon. Simplest: a Linux agent with Docker installed directly — the
  agent's filesystem *is* the Docker host, so the `-v "$PWD:..."` / `-v "$FLOWS_ROOT:..."`
  bind mounts line up. With docker-outside-of-docker (a mounted `/var/run/docker.sock`),
  those host paths must exist and resolve **on the Docker host**, not inside the agent
  container, or the mounts point at the wrong place.
- **No `agent { docker 'image' }` / `docker.image().inside {}` for the scanner.** Those
  override the image ENTRYPOINT and run as the Jenkins uid; the scanner must run as its
  own entrypoint and user. Use a plain `sh 'docker run ...'`, as above.
- **`sudo` may be unavailable.** Many agents have no passwordless `sudo` — use the
  `chmod 777 "$FLOWS_ROOT"` fallback for the flow-log dir.

## Limitations & notes

- **Dynamic and sandboxed, so it's heavier than a static scan.** It stands up a live
  target + proxy + flow-log dir and detonates real payloads — budget minutes per run,
  and the sandbox lifecycle (bring-up, readiness wait, teardown) is on you, not a
  one-shot binary.
- **Fail-closed, always.** Only exit `0` passes; `2` and any crash/OOM fail too. Do
  not `|| true` the scan, do not pipe it, and don't gate on `code != 1`.
- **Cloud key required.** CI agents have no local Ollama, so `provider: local` is out
  — use a BYOK cloud key. The `provider` in the config must match the deployed
  guardrail policy's configured cloud provider, or `POST /scans` is rejected `422`
  (→ exit `2`).
- **Telemetry & RAG degrade, not crash.** Without a correctly-owned flows dir mounted
  on both sides, non-confirmed findings land as `inconclusive_reason=telemetry_failure`.
  With no Ollama, RAG grounding degrades to none (documented, non-fatal).
- **Port `8080` is Jenkins' own default.** The scanner's proxy target is hardcoded to
  `localhost:8080`; don't run the sandbox on a host/agent already bound to `8080`.
- **The scanner runs as root** and writes `agent_traces/` and the evidence JSON into
  the workspace as root — reclaim them in `post` (the `--entrypoint chown` step above)
  so the next build can clean its workspace.
- **Bundled vs. your own target.** `target.ref: "juice-shop"` is a target id the
  bundled proxy's allowlist already knows; pointing at your own app requires that
  target to be in the proxy's allowlist.
- **Pin the images.** The quickstart uses `:latest` from Docker Hub
  (`0xp0p3ye/sentinelgate`, `0xp0p3ye/sentinelgate-mitmproxy`). For a reproducible
  gate, pin each by digest.
