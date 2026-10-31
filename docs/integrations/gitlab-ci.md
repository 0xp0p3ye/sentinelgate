# GitLab CI/CD

SentinelGate is an autonomous, multi-agent, LLM-driven web-application-security
**gate** for CI/CD. Like Trivy, it ships as a single container + CLI + exit
code, so it drops into any pipeline that can run a container. **Unlike** Trivy —
which statically matches a filesystem, image, or SBOM against known CVEs —
SentinelGate is *dynamic* (DAST-like, closer to OWASP ZAP's model): it stands up
a team of specialist exploit agents that detonate real payloads (SQLi, XSS, RCE,
upload/traversal) against a **live, running copy** of your app inside a Docker
sandbox, and an independent Verifier confirms exploitability **only from captured
proxy telemetry** — never an agent's self-report.

The practical consequence for GitLab CI: the scan does not read your source tree.
Your job must stand up the target app (and the telemetry bridge that fronts it)
**before** the scan step, then run the scanner container and gate on its exit
code. That makes a SentinelGate job heavier than a static scanner — it is minutes
of live attack traffic, not a seconds-long file scan.

> For the full cross-platform reference (every CLI flag, the exit-code contract,
> and the config schema), see [`docs/integrations/README.md`](./README.md). This
> page only shows what differs on GitLab. The ground-truth files in this repo are
> [`docs/api-contract.md`](../api-contract.md) (§3 gate-verdict derivation, §4
> exit codes), [`action.yml`](../../action.yml), and the validated GitHub
> Actions run at
> [`evaluation/results/juiceshop-validation-workflow.yml`](../../evaluation/results/juiceshop-validation-workflow.yml),
> which this page adapts.

---

## Prerequisites

- **A GitLab runner that can run privileged containers.** The sandbox is stood up
  with [Docker-in-Docker](https://docs.gitlab.com/ee/ci/docker/using_docker_build.html#use-docker-in-docker)
  (`docker:dind`), which requires the runner to allow privileged mode.
  GitLab.com's shared runners support this out of the box; a self-managed runner
  needs `privileged = true` in its `config.toml` and the `/certs/client` volume
  shared with the job.
- **The published images** (pulled from Docker Hub):
  - `0xp0p3ye/sentinelgate:latest` — the scanner. Its `ENTRYPOINT` is
    `["python3","/app/cli.py"]`, so whatever you append to `docker run` is passed
    to the CLI as the `scan ...` subcommand.
  - `0xp0p3ye/sentinelgate-mitmproxy:latest` — the egress/telemetry bridge
    (required; see [The sandbox](#the-sandbox-why-docker-in-docker)).
- **A BYOK LLM key.** A hosted runner has no local Ollama, so the zero-config
  `provider: local` path is unavailable; you must supply a cloud key. Store it as
  a **masked** (and ideally **protected**) GitLab CI/CD variable and reference it
  by *name* only (see [BYOK secrets](#byok-secrets-via-cicd-variables)).
- **Time and resources** to bring up the sandbox and run a live scan. Size the
  job `timeout:` to the scan budget plus bring-up/teardown.

---

## The sandbox (why Docker-in-Docker)

Because SentinelGate attacks a *live* target, the job must stand up, before the
scan:

1. **The target app** on an **internal-only** Docker network, with **no published
   host port** — the proxy is the only path in.
2. **The mitmproxy egress bridge** — the sole network path to the target *and* the
   source of the JSONL telemetry the Verifier reads. It publishes its proxy port
   on the Docker host loopback.
3. **A flow-log location shared between the proxy and the scanner**, writable by
   **uid 1000** before the proxy starts (mitmproxy's addon writes as uid 1000; if
   it cannot, the whole proxy container exits — fail-closed — and non-confirmed
   findings degrade to `inconclusive_reason=telemetry_failure`).

GitLab's plain `services:` keyword cannot model this: it attaches service
containers to the *job's* network (no internal-only, no-published-port sandbox),
and it gives you no way to share the flow-log volume with a separately-run scanner
container. Docker-in-Docker can, and it mirrors the repo's validated GitHub
Actions run one-to-one. The one thing to get right is the **dind filesystem
boundary**: containers you `docker run` are children of the *dind daemon*, a
sibling container that **cannot see this job's `$CI_PROJECT_DIR`**. So bind-mounts
of the checked-out workspace do not work; instead this pipeline uses a **named
volume** for the shared flow log and **`docker cp`** (which streams over the
Docker API, not a bind mount) to stage the config in and copy the evidence report
out.

---

## BYOK secrets via CI/CD variables

Set your key under **Settings → CI/CD → Variables** as **Masked** and
**Protected**. The config and the pipeline only ever reference the variable's
**name**; GitLab injects the value into the job environment, and `docker run -e
NAME` (no `=value`) forwards it into the scanner container by name. The scanner
image and the config never contain the key itself.

> **Protected variables are not exposed to pipelines on unprotected branches or to
> merge requests from forks.** That is why the pipeline below fails *closed* (an
> early `exit 1`) when the variable is empty, rather than skipping the scan and
> going green — a gate that silently passes because it never scanned anything is
> exactly the fail-open behaviour the exit-code contract exists to prevent.

Two cloud paths are supported:

| Path | `llm.provider` | `llm.api_key_env` | CI/CD variables to set |
|---|---|---|---|
| Single key | `openai` | `SENTINELGATE_OPENAI_API_KEY` | `SENTINELGATE_OPENAI_API_KEY` |
| Rotating pool | `openai` | `__SENTINELGATE_SHARED_GROQ_NIM_POOL__` | `GROQ_API_1`, `GROQ_API_2`, `GROQ_API_3`, `NVIDIA_NIM_API_KEY` |

Notes that will otherwise cost you a rejected scan:

- **The request provider must match the deployment's configured cloud provider**,
  or the scan is rejected (HTTP 422). This repo's default guardrail policy enables
  `provider: openai`; `anthropic` would be rejected against it.
- **The exploit-generation calls are `raw_hostile_content`-tier.** The config must
  carry **both** `scope: planning_and_raw_content` **and**
  `raw_content_tradeoff_acknowledged: true`. A bare `provider: openai` is not
  enough — see [`.github/sentinelgate.ci.yml`](../../.github/sentinelgate.ci.yml).
- The rotating-pool name `__SENTINELGATE_SHARED_GROQ_NIM_POOL__` is a **sentinel**,
  not a real env var — it tells the client factory to round-robin the pool.
  Groq and NVIDIA NIM are reached as `provider: openai` with a custom base URL;
  they are **not** new provider values.

---

## Step 1 — the target config

Commit this next to your `.gitlab-ci.yml` as `sentinelgate.gitlab.yml`. Trivy-style,
you point the tool at a config file rather than at a blind URL.

```yaml
# sentinelgate.gitlab.yml
target:
  # A target id the running sandbox + proxy allowlist knows. The job below
  # starts the target as a container named exactly "juice-shop", so reference
  # it by that name (not a compose-fragment path -- the scanner does not mount
  # the workspace and could not read such a file).
  ref: "juice-shop"
  name: "OWASP Juice Shop (GitLab CI)"

vuln_classes:
  - sqli
  - xss
  - upload_traversal
  # rce is omitted here: OWASP Juice Shop has no true OS-command-injection
  # surface in scope. Requesting a class the target cannot exercise produces a
  # report with no matching finding, which is an *invalid* report -> the CLI
  # exits 2 (treated as a blocking failure). See docs/api-contract.md Sec3.
  # Pick the subset your own target actually exposes. The full set is
  # [sqli, xss, rce, upload_traversal].

llm:
  provider: openai                           # must match the deployment's cloud provider or the scan is rejected (422)
  api_key_env: SENTINELGATE_OPENAI_API_KEY   # NAME of the env var holding the key -- never the key value
  scope: planning_and_raw_content            # required for the cloud exploit-generation path
  raw_content_tradeoff_acknowledged: true    # required when scope=planning_and_raw_content

budget:
  max_steps: 80
  max_tokens: 220000
  max_wall_clock_seconds: 1200

confidence_threshold: 0.7
confidence_review_floor: 0.05

# dashboard_report_url is intentionally omitted -> skip posting to SentinelGate's
# own reporting dashboard. (This is unrelated to GitLab's Security Dashboard;
# see the note at the bottom of this page.) Set it to a URL to enable reporting.
```

---

## Step 2 — the pipeline

```yaml
# .gitlab-ci.yml
stages:
  - security

sentinelgate:
  stage: security
  image: docker:27-cli            # Alpine + busybox sh (NOT bash) -- the script below is POSIX sh
  services:
    - docker:27-dind              # keep the dind major version in step with the client image

  # The gate MUST be able to fail the pipeline. `false` is already the default;
  # it is stated explicitly so nobody "relaxes" it. Only exit 0 may pass.
  allow_failure: false

  # 1200s scan budget (sentinelgate.gitlab.yml) + published-image pulls + sandbox
  # bring-up + teardown, with margin for a cold runner. There is no local image
  # build here (we pull the published image), so this is tighter than the repo's
  # own build-and-scan GitHub sample.
  timeout: 30m

  variables:
    DOCKER_HOST: tcp://docker:2376
    DOCKER_TLS_CERTDIR: "/certs"
    DOCKER_TLS_VERIFY: "1"
    DOCKER_CERT_PATH: "/certs/client"
    FLOWS_VOLUME: sg-flows
    SANDBOX_NET: sentinelgate-sandbox-juice

  before_script:
    - apk add --no-cache jq
    # Fail closed if the BYOK key is missing (expected on an unprotected branch
    # or a fork MR, which never receive protected variables). Block, never skip.
    - |
      if [ -z "$SENTINELGATE_OPENAI_API_KEY" ]; then
        echo "SENTINELGATE_OPENAI_API_KEY is not set (masked/protected CI/CD variable). Failing closed." >&2
        exit 1
      fi

  script:
    # 1) Shared flow-log volume, owned by uid 1000 BEFORE the proxy starts. The
    #    chown runs on the dind daemon via a throwaway container, because that is
    #    where the named volume actually lives.
    - docker volume create "$FLOWS_VOLUME"
    - docker run --rm -v "$FLOWS_VOLUME:/flows" alpine:3.20 chown -R 1000:1000 /flows

    # 2) Internal-only sandbox network: no route to the internet or the host.
    - docker network create --internal "$SANDBOX_NET"

    # 3) The live target. NODE_ENV=unsafe loads Juice Shop's config/unsafe.yml
    #    (challenges.safetyMode: disabled) so the in-scope challenges are
    #    reachable in a container. No published port -- the proxy is the only way
    #    in. Named exactly "juice-shop" to match the config's target.ref.
    - |
      docker run -d --name juice-shop --network "$SANDBOX_NET" \
        -e NODE_ENV=unsafe bkimminich/juice-shop:v20.3.0

    # 4) The mitmproxy egress bridge: sole path to the target, and the source of
    #    the JSONL telemetry the Verifier reads. 8080 = proxy, 8081 = flow API;
    #    both published on the dind host loopback. Mounts the shared volume.
    - |
      docker run -d --name mitmproxy --network "$SANDBOX_NET" \
        -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
        -v "$FLOWS_VOLUME:/flows" \
        0xp0p3ye/sentinelgate-mitmproxy:latest

    # 5) Wait until the target answers THROUGH the proxy. The probe runs as a
    #    --network host container so it shares the dind host's loopback -- the
    #    same view the scanner has. The proxy resolves "juice-shop" on the
    #    internal network, so the probe itself does not need that DNS name.
    - |
      echo "Waiting for juice-shop via the proxy..."
      i=0
      until docker run --rm --network host curlimages/curl:8.11.1 \
              -sf -x http://127.0.0.1:8080 \
              http://juice-shop:3000/rest/admin/application-version >/dev/null 2>&1; do
        i=$((i+1))
        if [ "$i" -ge 30 ]; then
          echo "juice-shop did not become reachable through the proxy" >&2
          exit 1
        fi
        sleep 2
      done
      echo "juice-shop reachable through the proxy."

    # 6) Stage the config INTO the scanner and run the gate. Sibling containers
    #    cannot see this job's $CI_PROJECT_DIR, so we `docker create`, `docker cp`
    #    the config in, then `docker start -a` to capture the REAL exit code.
    #    The scanner joins the dind host net (--network host) so its default
    #    proxy client (127.0.0.1:8080) reaches mitmproxy's published port, and it
    #    mounts the shared flow volume so the Verifier has real telemetry.
    #    GITHUB_SHA: the CLI needs a build identity -- a commit_sha or an
    #    image_digest -- or it exits 2 BEFORE scanning (cli.py's run_scan_via_cli
    #    guard; POST /scans also rejects the request with 422 without one). It
    #    resolves the commit from $GITHUB_SHA, else `git rev-parse HEAD`; on
    #    GitLab no git checkout is mounted into this container (the dind boundary
    #    above), so forward GitLab's own $CI_COMMIT_SHA under that name. A commit
    #    SHA is public build metadata, not a secret, so it is passed by value --
    #    unlike the BYOK key, which is still forwarded by name only.
    - |
      docker create --name sg-scan --network host \
        -v "$FLOWS_VOLUME:/sentinelgate-flows" \
        -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows \
        -e GITHUB_SHA="$CI_COMMIT_SHA" \
        -e SENTINELGATE_OPENAI_API_KEY \
        0xp0p3ye/sentinelgate:latest \
        scan --config /sentinelgate.gitlab.yml --output-json /evidence.json
      docker cp sentinelgate.gitlab.yml sg-scan:/sentinelgate.gitlab.yml

      set +e
      docker start -a sg-scan
      EXIT_CODE=$?
      set -e

      # Copy the evidence report out for the artifact. `|| true` guards ONLY the
      # copy (e.g. the scanner crashed before writing it) -- never the gate's
      # own exit code.
      docker cp sg-scan:/evidence.json "$CI_PROJECT_DIR/sentinelgate-evidence.json" || true

      if [ -f "$CI_PROJECT_DIR/sentinelgate-evidence.json" ]; then
        VERDICT=$(jq -r '.gate_verdict // "inconclusive"' "$CI_PROJECT_DIR/sentinelgate-evidence.json")
      else
        VERDICT="inconclusive"
      fi
      echo "SentinelGate gate_verdict=${VERDICT} (exit ${EXIT_CODE})"

      # The ONLY exit code that may pass is 0. 1=block, 2=inconclusive, and any
      # other abnormal exit (137 OOM, image failed to start, crash) all fail the
      # job. Preserve the exact code so operators can see WHY it blocked.
      exit "$EXIT_CODE"

  after_script:
    # Best-effort teardown. after_script runs even when the gate failed, and its
    # own failures never change the job result. The dind daemon is ephemeral, so
    # this is hygiene, not correctness.
    - docker rm -f sg-scan juice-shop mitmproxy 2>/dev/null || true
    - docker network rm "$SANDBOX_NET" 2>/dev/null || true
    - docker volume rm "$FLOWS_VOLUME" 2>/dev/null || true

  artifacts:
    when: always                  # keep the evidence report even on a blocking failure
    paths:
      - sentinelgate-evidence.json
    expire_in: 30 days
    # NOT artifacts:reports:dast -- see "GitLab Security Dashboard" below.
```

### Rotating key pool variant

To use the round-robin pool instead of a single key, change two things. In
`sentinelgate.gitlab.yml`:

```yaml
llm:
  provider: openai
  api_key_env: __SENTINELGATE_SHARED_GROQ_NIM_POOL__   # sentinel name -> use the pool
  scope: planning_and_raw_content
  raw_content_tradeoff_acknowledged: true
```

and in the scan container's `docker create`, forward the four pool variables by
name instead of the single key (set each as a masked CI/CD variable):

```sh
docker create --name sg-scan --network host \
  -v "$FLOWS_VOLUME:/sentinelgate-flows" \
  -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows \
  -e GITHUB_SHA="$CI_COMMIT_SHA" \
  -e GROQ_API_1 -e GROQ_API_2 -e GROQ_API_3 -e NVIDIA_NIM_API_KEY \
  0xp0p3ye/sentinelgate:latest \
  scan --config /sentinelgate.gitlab.yml --output-json /evidence.json
```

(Update the `before_script` presence check to require those variables instead of
`SENTINELGATE_OPENAI_API_KEY`.)

---

## How the gate result maps to pass/fail

The scan writes a `gate_verdict` into the evidence report and exits with a code
derived directly from it ([`docs/api-contract.md`](../api-contract.md) §4):

| Exit code | `gate_verdict` | CI behavior |
|---|---|---|
| `0` | `pass` | Build may proceed. |
| `1` | `block` | Fail the build. |
| `2` | `inconclusive` | **Fail the build — treat exactly like `1`.** |

**The only exit code that may pass a build is `0`.** Everything else blocks — not
just `1` and `2`, but any abnormal termination the exit code cannot express
cleanly: an OOM kill (`137`), a CLI crash, an image that fails to start, an
unreachable backend, or a report that fails schema validation. That is why the
pipeline gates on `docker start -a`'s exit code with exit code `0` as the only
pass condition — never "did it avoid exit `1`" — and why there is no `|| true` on
the gate step and no `allow_failure: true`. Exit `2`
exists as a distinct code only so operators can see *why* a build blocked
(telemetry couldn't finish vs. a confirmed exploit); CI does the same thing for
both, which is fail.

---

## Reading the result

**From the job log.** The gate step prints a single summary line you can scan for:

```
SentinelGate gate_verdict=block (exit 1)
```

A `block` means the Verifier confirmed at least one exploit from real captured
telemetry. `inconclusive` is broader than an infrastructure failure: per
[`docs/api-contract.md`](../api-contract.md) §3 it also covers the run erroring
out (e.g. missing telemetry), any finding whose `verdict` is `inconclusive`
(ambiguous signal), or any finding held for human review
(`review_status=reviewable`, such as a sub-threshold-confidence result). All of
them turn the job red.

**From the artifact.** The full evidence report is uploaded as
`sentinelgate-evidence.json` on every run (`when: always`), including on a
blocking failure. Download it from the job's **Artifacts** panel (or
`Pipeline → Jobs → Browse`) and inspect it:

```sh
jq '.gate_verdict, (.findings[] | {vuln_class, verdict, confidence})' sentinelgate-evidence.json
```

Confirmed findings carry the captured request/response telemetry the Verifier
used, so a `block` is auditable rather than a bare assertion.

---

## What a failing gate looks like

Against OWASP Juice Shop — which is *deliberately* vulnerable — a correct run ends
`block` (or `inconclusive` if telemetry is degraded), the job goes red, and the
pipeline stops. **That is the gate working, not the pipeline breaking.** You will
see the red `security` stage, the `gate_verdict=block (exit 1)` line in the log,
and the `sentinelgate-evidence.json` artifact attached to the failed job. Point
the config at a hardened build of the same app and a clean run exits `0` and the
stage goes green.

---

## GitLab Security Dashboard (an honest limitation)

GitLab's Security Dashboard and the merge-request security widget ingest reports
in GitLab's **own** schemas (`gl-sast-report.json`, `gl-dast-report.json`,
container-scanning JSON, etc.), declared via `artifacts:reports:`. SentinelGate
emits its **own** format (`api/evidence_report.schema.json`), which is **not** one
of those schemas. So out of the box:

- The report is attached with **`artifacts:paths:`** — a plain downloadable file —
  and the gate surfaces as a **passed/failed job** (a red pipeline on `block`).
- Do **not** put it under `artifacts:reports:dast`: GitLab would try to validate
  it against `gl-dast-report.json` and reject it, and nothing useful would appear
  in the dashboard anyway.
- There are therefore **no** entries in the Security Dashboard or MR security
  widget from SentinelGate without extra work.

**Possible enhancement (not provided here, do not assume it exists):** because
SentinelGate is DAST-like, a format converter from its evidence report to GitLab's
`gl-dast-report.json` schema could populate the Security Dashboard. That converter
does not ship with SentinelGate today — treat it as a future enhancement, not a
working feature.

> Separately, the config's optional `dashboard_report_url` posts to
> **SentinelGate's own** reporting dashboard and is **unrelated** to GitLab's
> Security Dashboard. Leaving it unset simply skips that POST; it never changes the
> gate verdict or the exit code.

---

## Limitations and overhead

- **Sandbox overhead.** Every run stands up the target plus the proxy and runs a
  live, multi-agent attack — minutes, not seconds. Size `timeout:` and runner
  resources accordingly; this is fundamentally heavier than a static scanner.
- **Privileged dind required.** The sandbox needs a runner that allows privileged
  containers (for `docker:dind`). On a locked-down runner that forbids this, this
  pipeline will not run as written.
- **dind filesystem boundary.** Sibling containers cannot see `$CI_PROJECT_DIR`,
  which is why this pipeline uses a named volume + `docker cp` rather than
  bind-mounting the workspace. Do not "simplify" it back to bind mounts.
- **No local Ollama on hosted runners.** You must use a cloud BYOK key. RAG
  grounding (which calls Ollama) is unavailable on a hosted runner and degrades
  gracefully to none — documented behaviour, matching the repo's own validation
  run, not a bug.
- **Vuln-class coverage.** Requesting a class your target has no surface for can
  make the report invalid and block with exit `2`. List only the classes your
  target actually exposes.
- **Not yet run on a real GitLab runner.** This pipeline *adapts* the repo's
  validated GitHub Actions workflow
  ([`evaluation/results/juiceshop-validation-workflow.yml`](../../evaluation/results/juiceshop-validation-workflow.yml))
  to GitLab's Docker-in-Docker model. The SentinelGate contract (images, CLI
  flags, exit codes, config shape, uid-1000 flows requirement) is verified against
  the real code, but the GitLab YAML itself has not been executed end-to-end on a
  live GitLab runner. Validate it on your own runner before relying on it as a
  release gate.
