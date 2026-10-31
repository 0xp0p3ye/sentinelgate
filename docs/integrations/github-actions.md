# GitHub Actions

Run SentinelGate as a release gate in a GitHub Actions workflow.

SentinelGate is packaged the way Trivy is — a single published container image
plus a CLI plus an exit code — so any runner that can run a container can run
the gate. What happens *inside* that container is not a Trivy-style scan,
though. SentinelGate is a **dynamic** gate, closer to OWASP ZAP's model than to
a filesystem/image/SBOM CVE scan: it stands up a team of specialist exploit
agents that detonate real payloads (SQLi, XSS, RCE, upload/path-traversal)
against a **live, running** copy of the target application inside a Docker
sandbox, and an independent Verifier confirms exploitability **only** from real
telemetry captured in the sandbox — chiefly the egress proxy's HTTP flow log —
never from an agent's own self-report.

Two practical consequences shape every workflow on this page:

- **The target must be running.** SentinelGate does not read your source tree.
  Before the scan step you stand up the target app and the mitmproxy egress
  bridge (the "sandbox"). This is real overhead a static scanner does not have —
  budget for it.
- **The gate is fail-closed.** The scan ends in exactly one terminal verdict,
  surfaced as a CLI exit code. Only exit `0` may pass a build; everything else
  blocks. See [The gate contract](#the-gate-contract) below.

For the full, platform-independent reference (every CLI flag, the complete
config schema, the exit-code contract, the BYOK key model), see
[`docs/integrations/README.md`](./README.md). This page shows the GitHub
Actions specifics and keeps the shared material brief.

---

## Prerequisites

- **The ability to run containers on the runner.** Everything below uses
  GitHub-hosted `ubuntu-latest`. `--network host` and uid-based bind-mount
  ownership are used, so these workflows are **Linux runners only** (not
  macOS/Windows hosted runners).
- **The published images** (Docker Hub):
  - `0xp0p3ye/sentinelgate:latest` — the scanner. Its `ENTRYPOINT` is
    `["python3","/app/cli.py"]`, so whatever you append to `docker run` is
    passed straight to the CLI.
  - `0xp0p3ye/sentinelgate-mitmproxy:latest` — the egress/telemetry bridge
    (required; it is the only network path to the target and the source of the
    Verifier's evidence).
- **A BYOK LLM key** set as a repository secret. A GitHub-hosted runner has no
  local Ollama, so the zero-config `llm.provider: local` path is not available
  there — hosted runners must use a cloud key. Under the images' default
  guardrail policy the provider must be **`openai`** (see
  [Wiring secrets](#wiring-secrets)).

---

## The gate contract

The exit code *is* the result. It maps directly from the report's
`gate_verdict` (`docs/api-contract.md` §3–§4):

| Exit code | `gate_verdict`  | CI behaviour                                    |
| --------- | --------------- | ----------------------------------------------- |
| `0`       | `pass`          | Build may proceed.                              |
| `1`       | `block`         | **Fail the build** — a payload was proven.      |
| `2`       | `inconclusive`  | **Fail the build — treat exactly like `1`.**    |

**The only exit code that may pass a build is `0`.** Everything else blocks —
not just `1` and `2`, but any abnormal termination the exit code cannot express
cleanly: an OOM kill (`137`), a CLI crash, an image that fails to start, an
unreachable backend, or an evidence report that fails schema validation. So a
correct GitHub Actions integration tests **"did this step exit `0`"** as the
pass condition, never "did it avoid exit `1`".

This is why no step that carries the verdict uses `|| true`,
`continue-on-error: true`, or otherwise swallows the exit code: any of those
would let exit `2` or a crash pass silently, which is exactly the fail-open
behaviour the contract exists to prevent. (You will see `|| true` on the
teardown steps below — those must not fail the job — and Path B's scan step runs
under `set +e`, but only to hand its exit code to the final gating step, never
to discard it.)

### What a failing gate looks like

- **`block` (exit 1)** — the Verifier confirmed at least one payload worked,
  from captured telemetry. The build should not ship. The confirmed finding(s)
  are in the evidence report (see [Reading the result](#reading-the-result)).
- **`inconclusive` (exit 2)** — the gate could not reach a clean verdict:
  a sandbox or telemetry failure, a finding routed to human review, a malformed
  report, or the scan erroring out. The report's `inconclusive_reason` says
  which. A very common cause in CI is `telemetry_failure` — the scanner could
  not read the proxy's flow log (see the `flows-root` wiring below); fix that
  rather than suppressing the exit code.

---

## The target config

SentinelGate is Trivy-style: you point the CLI at a config file, not at a blind
URL. Both workflow shapes below use a config like this. The committed
[`.github/sentinelgate.ci.yml`](../../.github/sentinelgate.ci.yml) is a
ready-made copy you can point at directly.

```yaml
# sentinelgate-ci.yml
target:
  # Must resolve to a target id the deployment's allowlist already knows.
  # The published images ship an allowlist covering the two bundled sandbox
  # targets (juice-shop, dvwa) — see Limitations. "juice-shop" matches exactly;
  # a path like ./sandbox/juice-shop/... also resolves to it.
  ref: "juice-shop"
  name: "OWASP Juice Shop (CI)"

vuln_classes: [sqli, xss, rce, upload_traversal]

llm:
  provider: openai                          # must match the deployed guardrail
                                            # policy's cloud provider, or the
                                            # scan is rejected (422). anthropic
                                            # 422s against the default policy.
  api_key_env: SENTINELGATE_OPENAI_API_KEY  # the NAME of the env var that holds
                                            # the key — never the key value.
  # The exploit-generation calls are "raw_hostile_content" tier, which requires
  # the request itself to carry BOTH of these — a bare provider override is not
  # enough:
  scope: planning_and_raw_content
  raw_content_tradeoff_acknowledged: true

budget: { max_steps: 80, max_tokens: 220000, max_wall_clock_seconds: 2400 }
confidence_threshold: 0.7        # >= 0.7 (the guardrail-policy floor)
confidence_review_floor: 0.05
# dashboard_report_url: http://...   # optional — omit to skip reporting.
```

> The `scope` / `raw_content_tradeoff_acknowledged` pair is the single most
> common misconfiguration. Without both, every real exploit-generation call is
> routed to local Ollama — unreachable on a hosted runner — and the scan ends
> `inconclusive`. A `--llm-provider openai` override alone does **not** fix this;
> the override layers on top of a config that must already satisfy the tier.

---

## Path A — the composite Action (quickest)

The repo ships a composite Action ([`action.yml`](../../action.yml)) so a
workflow does not have to hand-write the scanner's `docker run`. A non-zero exit
from the scan **fails the step automatically** — the Action runs the CLI and
re-raises its exit code, so you do not write any gating logic yourself.

A minimal step:

```yaml
- name: SentinelGate
  id: gate
  uses: ./                         # action.yml must sit at the repo root; until it is
                                   # published as sentinelgate/sentinelgate-action@vX
                                   # (not yet), external users vendor action.yml into
                                   # their own repo. Do not invent an owner/repo path.
  env:
    # The value is read from a repository secret here; the Action only ever
    # forwards the env var by NAME into the container (see below).
    SENTINELGATE_OPENAI_API_KEY: ${{ secrets.SENTINELGATE_OPENAI_API_KEY }}
  with:
    config: .github/sentinelgate.ci.yml
    llm-provider: openai
    llm-api-key-env: SENTINELGATE_OPENAI_API_KEY
    flows-root: ${{ env.FLOWS_ROOT }}   # from the sandbox step below
```

### Inputs

| Input                  | Required | Purpose                                                                                                    |
| ---------------------- | -------- | ---------------------------------------------------------------------------------------------------------- |
| `config`               | yes      | Path to the target config. Default `sentinelgate.yml`.                                                      |
| `llm-provider`         | no       | `local` \| `openai` \| `anthropic`. Overrides the config's `llm.provider`.                                  |
| `llm-api-key-env`      | no       | **Name** of the env var holding the BYOK key — never the value. Required when `llm-provider` is non-local.  |
| `extra-env-vars`       | no       | Comma-separated **additional** env var NAMES to forward (each as its own `-e NAME`). Used by the key pool.  |
| `flows-root`           | no       | Host path to the mitmproxy flow-log dir to bind-mount in + sets `SENTINELGATE_FLOWS_ROOT`. Omit → telemetry degrades to `inconclusive`. |
| `vuln-classes`         | no       | Comma-separated subset of `sqli,xss,rce,upload_traversal`, overriding the config's list.                   |
| `confidence-threshold` | no       | Overrides the config's `confidence_threshold` (must be `>= 0.7`).                                          |
| `dashboard-report-url` | no       | Where to POST the evidence report. Omit to skip reporting.                                                  |
| `fail-on-inconclusive` | no       | **Documentation only.** `inconclusive` always fails. Setting it `false` is rejected by the Action.         |

### Outputs

| Output                 | Value                                                               |
| ---------------------- | ------------------------------------------------------------------- |
| `gate_verdict`         | `pass` \| `block` \| `inconclusive`                                 |
| `exit_code`            | `0` (pass) \| `1` (block) \| `2` (inconclusive)                     |
| `evidence_report_path` | Local path to the full JSON evidence report for the run.            |

> **Caveat — these outputs are not wired up yet.** `action.yml`'s `outputs:`
> block gives each output a description but no `value:` mapping, which a
> composite action requires in order to export a step's output to its caller.
> Until that is fixed, `steps.<id>.outputs.gate_verdict` / `exit_code` /
> `evidence_report_path` read back **empty** in the calling workflow. This does
> not weaken the gate — the scan step re-raises the CLI's exit code, so a
> non-zero result still fails the step and the job — but to read the verdict
> inside the job, read the evidence report the Action always writes to
> `$RUNNER_TEMP/sentinelgate-evidence.json` (see the summary step below), not the
> step outputs. Path B, which calls the image directly, mirrors the shape of the
> project's real validation run.

The Action also uploads that report as an artifact named
**`sentinelgate-evidence`** on its own. Do not add a second
`actions/upload-artifact` step with the same name —
`upload-artifact@v4` rejects duplicate artifact names.

### The Action still needs the sandbox — and an image

Path A removes the scanner's `docker run` boilerplate; it does **not** remove
the sandbox. You still stand up the target + proxy + flows directory first. Two
image notes, both from the real files:

- The Action's pinned image tag is a placeholder
  (`ghcr.io/sentinelgate/sentinelgate:latest`, not yet published). On a fresh
  runner you make that tag resolve to the real published image first — Docker
  uses a matching **local** tag before it ever tries to pull:

  ```bash
  docker pull 0xp0p3ye/sentinelgate:latest
  docker tag  0xp0p3ye/sentinelgate:latest ghcr.io/sentinelgate/sentinelgate:latest
  ```

  (Inside this repo you can instead `docker build -t ghcr.io/sentinelgate/sentinelgate:latest .`
  — that needs the project's own Dockerfile, so it is the in-repo variant only.)

A complete Path A job:

```yaml
name: SentinelGate (composite Action)

on:
  push:        { branches: [main] }
  pull_request: { branches: [main] }   # fork PRs fail closed — see below

permissions:
  contents: read

jobs:
  gate:
    runs-on: ubuntu-latest
    # .github/sentinelgate.ci.yml sets a 2400s budget and the CLI adds a ~120s
    # poll buffer (~42 min) before any image pull, sandbox bring-up or teardown.
    # 45 is too tight for a cold ubuntu-latest VM; match ci-cd.yml's 70 (or point
    # at a config with a smaller budget and lower this to suit — raise both
    # together).
    timeout-minutes: 70
    steps:
      - uses: actions/checkout@v4

      - name: Require the BYOK secret
        # Cheap and first: a missing secret (e.g. a fork PR) should fail in
        # seconds, not after standing up the whole sandbox.
        env:
          SENTINELGATE_OPENAI_API_KEY: ${{ secrets.SENTINELGATE_OPENAI_API_KEY }}
        run: |
          if [ -z "$SENTINELGATE_OPENAI_API_KEY" ]; then
            echo "::error::SENTINELGATE_OPENAI_API_KEY is not set (expected on a fork PR). Failing closed."
            exit 1
          fi

      - name: Make the Action's image tag resolve
        run: |
          docker pull 0xp0p3ye/sentinelgate:latest
          docker tag  0xp0p3ye/sentinelgate:latest ghcr.io/sentinelgate/sentinelgate:latest

      - name: Prepare the mitmproxy flow-log directory
        # Must exist and be owned by uid 1000 BEFORE the proxy starts, or the
        # proxy addon's /flows write crash-loops the container (fail-closed).
        run: |
          mkdir -p "$PWD/.sentinelgate/flows"
          sudo chown 1000:1000 "$PWD/.sentinelgate/flows"
          echo "FLOWS_ROOT=$PWD/.sentinelgate/flows" >> "$GITHUB_ENV"

      - name: Stand up the sandbox (target + egress proxy)
        run: |
          set -e
          docker network create --internal sentinelgate-sandbox-juice

          # NODE_ENV=unsafe loads Juice Shop's shipped config/unsafe.yml, which
          # disables safetyMode so the in-scope challenges are reachable in a
          # container. No published host port: the proxy is the only way in.
          docker run -d --name juice-shop --network sentinelgate-sandbox-juice \
            -e NODE_ENV=unsafe bkimminich/juice-shop:v20.3.0

          # The egress bridge: sole network path to the target, and the source
          # of the JSONL telemetry the Verifier reads. Publishes 8080 on
          # loopback so the scanner (run with --network host) can reach it.
          docker run -d --name mitmproxy --network sentinelgate-sandbox-juice \
            -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
            -v "$FLOWS_ROOT:/flows" \
            0xp0p3ye/sentinelgate-mitmproxy:latest

          echo "Waiting for the target to answer through the proxy..."
          for i in $(seq 1 30); do
            if curl -sf -x http://127.0.0.1:8080 \
                 http://juice-shop:3000/rest/admin/application-version >/dev/null 2>&1; then
              echo "reachable (attempt $i)"; break
            fi
            sleep 2
          done

      - name: SentinelGate
        id: gate
        uses: ./
        env:
          SENTINELGATE_OPENAI_API_KEY: ${{ secrets.SENTINELGATE_OPENAI_API_KEY }}
        with:
          config: .github/sentinelgate.ci.yml
          llm-provider: openai
          llm-api-key-env: SENTINELGATE_OPENAI_API_KEY
          flows-root: ${{ env.FLOWS_ROOT }}
        # A non-zero exit fails THIS step and the job automatically.

      - name: Summarise the verdict
        if: always()      # action.yml writes no job summary of its own
        run: |
          # Read the verdict from the report the Action always writes under
          # $RUNNER_TEMP. The Action's declared step outputs are unavailable to
          # the caller (see the Outputs caveat above), so don't rely on them.
          REPORT="$RUNNER_TEMP/sentinelgate-evidence.json"
          if [ -f "$REPORT" ]; then
            VERDICT=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('gate_verdict','inconclusive'))" "$REPORT" 2>/dev/null || echo inconclusive)
          else
            VERDICT="inconclusive"
          fi
          echo "## SentinelGate verdict: \`${VERDICT}\`" >> "$GITHUB_STEP_SUMMARY"

      - name: Tear down the sandbox
        if: always()
        run: |
          docker rm -f juice-shop mitmproxy || true
          docker network rm sentinelgate-sandbox-juice || true
```

---

## Path B — self-contained workflow (full sandbox + evidence + scoreboard)

This is the canonical end-to-end example, adapted from the project's real
validation run
([`evaluation/results/juiceshop-validation-workflow.yml`](../../evaluation/results/juiceshop-validation-workflow.yml)).
It stands up the sandbox, captures the Juice Shop challenge scoreboard before
and after, runs the scanner by calling the published image directly (no
composite Action, so you can see every moving part), diffs the scoreboard,
uploads the evidence report as an artifact, and gates the job on the verdict.

It uses the **rotating key pool** (three Groq keys + one NVIDIA NIM key) as its
BYOK backend. Swap in the single-key form from
[Wiring secrets](#wiring-secrets) if you only have one key.

```yaml
name: SentinelGate security gate

on:
  workflow_dispatch: {}
  push:         { branches: [main] }
  pull_request: { branches: [main] }   # fork PRs get no secrets -> fail closed

permissions:
  contents: read     # least privilege: this job only checks the repo out

jobs:
  sentinelgate-scan:
    runs-on: ubuntu-latest
    # Size this around budget.max_wall_clock_seconds in the config below, plus
    # cold image pulls and sandbox bring-up/teardown. Raise BOTH together if you
    # raise the budget: here max_wall_clock_seconds=1200 -> timeout-minutes: 25.
    timeout-minutes: 25
    steps:
      - uses: actions/checkout@v4

      - name: Require the BYOK pool secrets
        # First and cheap. A fork PR (no secrets) fails here in seconds rather
        # than after a full sandbox bring-up.
        env:
          GROQ_API_1: ${{ secrets.GROQ_API_1 }}
          GROQ_API_2: ${{ secrets.GROQ_API_2 }}
          GROQ_API_3: ${{ secrets.GROQ_API_3 }}
          NVIDIA_NIM_API_KEY: ${{ secrets.NVIDIA_NIM_API_KEY }}
        run: |
          set -e
          for v in GROQ_API_1 GROQ_API_2 GROQ_API_3 NVIDIA_NIM_API_KEY; do
            if [ -z "${!v}" ]; then
              echo "::error::$v is not set (Settings -> Secrets and variables -> Actions). Failing closed."
              exit 1
            fi
          done

      - name: Prepare the mitmproxy flow-log directory
        # uid 1000 before first use, or the proxy addon's /flows write
        # crash-loops the container (fail-closed). Without it, non-confirmed
        # findings degrade to inconclusive_reason=telemetry_failure.
        run: |
          mkdir -p "$PWD/.sentinelgate/flows"
          sudo chown 1000:1000 "$PWD/.sentinelgate/flows"
          echo "FLOWS_ROOT=$PWD/.sentinelgate/flows" >> "$GITHUB_ENV"

      - name: Bring up the Juice Shop + mitmproxy sandbox
        run: |
          set -e
          docker network create --internal sentinelgate-sandbox-juice

          docker run -d --name juice-shop --network sentinelgate-sandbox-juice \
            -e NODE_ENV=unsafe bkimminich/juice-shop:v20.3.0

          docker run -d --name mitmproxy --network sentinelgate-sandbox-juice \
            -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
            -v "$FLOWS_ROOT:/flows" \
            0xp0p3ye/sentinelgate-mitmproxy:latest

          echo "Waiting for juice-shop to answer through the proxy..."
          for i in $(seq 1 30); do
            if curl -sf -x http://127.0.0.1:8080 \
                 http://juice-shop:3000/rest/admin/application-version >/dev/null 2>&1; then
              echo "reachable (attempt $i)"; break
            fi
            sleep 2
          done

      # ---- Scoreboard capture is Juice-Shop-specific (its /api/Challenges) ----
      - name: Capture the Juice Shop challenge baseline
        run: |
          curl -s -x http://127.0.0.1:8080 \
            http://juice-shop:3000/api/Challenges -o baseline-challenges.json
          python3 -c "
          import json
          data = json.load(open('baseline-challenges.json'))['data']
          solved = sorted(c['name'] for c in data if c.get('solved'))
          print(f'Baseline: {len(solved)}/{len(data)} solved -> {solved}')
          "

      - name: Write the SentinelGate target config
        run: |
          cat > sentinelgate-juiceshop.yml <<'EOF'
          target:
            ref: "juice-shop"
            name: "OWASP Juice Shop (GitHub Actions run)"
          vuln_classes:
            - sqli
            - xss
            - upload_traversal
            # rce excluded here: this target has no true OS-command-injection
            # surface in scope. Include it for a target that does.
          llm:
            provider: openai
            # Sentinel NAME (not a real env var): tells the client factory to
            # use the round-robin pool of the four keys forwarded below.
            api_key_env: __SENTINELGATE_SHARED_GROQ_NIM_POOL__
            scope: planning_and_raw_content
            raw_content_tradeoff_acknowledged: true
          budget:
            max_steps: 80
            max_tokens: 220000
            max_wall_clock_seconds: 1200
          confidence_threshold: 0.7
          confidence_review_floor: 0.05
          EOF

      - name: Run SentinelGate
        id: sentinelgate
        env:
          GROQ_API_1: ${{ secrets.GROQ_API_1 }}
          GROQ_API_2: ${{ secrets.GROQ_API_2 }}
          GROQ_API_3: ${{ secrets.GROQ_API_3 }}
          NVIDIA_NIM_API_KEY: ${{ secrets.NVIDIA_NIM_API_KEY }}
        run: |
          # set +e so later steps (scoreboard diff, summary, artifact, teardown)
          # always run. This step does NOT gate the job — the final step does.
          set +e
          docker run --rm --network host \
            -v "$PWD:/workspace" -w /workspace \
            -v "$FLOWS_ROOT:/sentinelgate-flows" \
            -e GROQ_API_1 -e GROQ_API_2 -e GROQ_API_3 -e NVIDIA_NIM_API_KEY \
            -e SENTINELGATE_FLOWS_ROOT=/sentinelgate-flows \
            0xp0p3ye/sentinelgate:latest \
            scan --config sentinelgate-juiceshop.yml --output-json sentinelgate-evidence.json
          EXIT_CODE=$?
          set -e
          echo "exit_code=${EXIT_CODE}" >> "$GITHUB_OUTPUT"
          if [ -f sentinelgate-evidence.json ]; then
            VERDICT=$(python3 -c "import json; print(json.load(open('sentinelgate-evidence.json')).get('gate_verdict','inconclusive'))")
          else
            VERDICT="inconclusive"
          fi
          echo "gate_verdict=${VERDICT}" >> "$GITHUB_OUTPUT"

      - name: Capture the Juice Shop challenge state after the scan
        if: always()
        run: |
          curl -s -x http://127.0.0.1:8080 \
            http://juice-shop:3000/api/Challenges -o after-challenges.json
          python3 -c "
          import json
          before = {c['name'] for c in json.load(open('baseline-challenges.json'))['data'] if c.get('solved')}
          after_data = json.load(open('after-challenges.json'))['data']
          after = {c['name'] for c in after_data if c.get('solved')}
          newly = sorted(after - before)
          json.dump({'newly_solved': newly, 'total_challenges': len(after_data)},
                    open('challenge-diff.json','w'), indent=2)
          print(f'{len(newly)} newly solved by this scan: {newly}')
          "

      - name: Report verdict
        if: always()
        run: |
          {
            echo "## SentinelGate verdict: \`${{ steps.sentinelgate.outputs.gate_verdict }}\`"
            echo "Exit code: \`${{ steps.sentinelgate.outputs.exit_code }}\`"
            echo ""
            echo "### Juice Shop challenges newly solved by this scan"
            if [ -f challenge-diff.json ]; then
          # Dedented to the block-scalar base column on purpose: a `python3 -c`
          # program must not carry a common leading indent, or Python raises
          # IndentationError (the surrounding if/braces only indent the shell).
          python3 -c "
          import json
          d = json.load(open('challenge-diff.json'))
          print(f\"{len(d['newly_solved'])} of {d['total_challenges']} total:\")
          for name in d['newly_solved']:
              print(f'- {name}')
          "
            fi
          } >> "$GITHUB_STEP_SUMMARY"

      - name: Upload evidence report + challenge snapshots
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: sentinelgate-juiceshop-evidence
          path: |
            sentinelgate-evidence.json
            baseline-challenges.json
            after-challenges.json
            challenge-diff.json
          if-no-files-found: ignore

      - name: Tear down the sandbox
        if: always()
        run: |
          docker rm -f juice-shop mitmproxy || true
          docker network rm sentinelgate-sandbox-juice || true

      - name: Fail the job on a non-pass verdict
        if: always()
        run: |
          # This step carries the whole gate. The scan step above ran under
          # set +e and stayed green on purpose. Here we fail the job for ANY
          # exit code that is not exactly "0" — including an empty value from a
          # scan step that was skipped or crashed. That is the fail-closed rule:
          # only exit 0 passes.
          EXIT_CODE="${{ steps.sentinelgate.outputs.exit_code }}"
          if [ "$EXIT_CODE" != "0" ]; then
            echo "::error::SentinelGate blocked the build: gate_verdict=${{ steps.sentinelgate.outputs.gate_verdict }} (exit ${EXIT_CODE:-<none>}). See the sentinelgate-juiceshop-evidence artifact for the confirmed findings."
            exit 1
          fi
```

> Against OWASP Juice Shop specifically — an intentionally vulnerable app — a
> `block` or `inconclusive` verdict is the *expected* outcome and the point of a
> validation run, not a broken workflow. For a real target you are gating, exit
> `0` is the result you want.

---

## Wiring secrets

Set the key(s) as **repository secrets** (Settings → Secrets and variables →
Actions), then forward them into the job by **name**. A SentinelGate config
never contains a key value — only the *name* of the env var that holds it. Read
secrets through an `env:` block rather than interpolating `${{ secrets.* }}`
directly into a shell script body, so a key containing shell metacharacters
cannot break out of the script.

### Single key (one `openai` key)

Config:

```yaml
llm:
  provider: openai
  api_key_env: SENTINELGATE_OPENAI_API_KEY
  scope: planning_and_raw_content
  raw_content_tradeoff_acknowledged: true
```

Secret: `SENTINELGATE_OPENAI_API_KEY`. Via the Action, pass
`llm-provider: openai` + `llm-api-key-env: SENTINELGATE_OPENAI_API_KEY` and wire
the secret in `env:` (as in Path A). Via a raw `docker run`, add
`-e SENTINELGATE_OPENAI_API_KEY`.

### Rotating key pool (3 Groq + 1 NVIDIA NIM)

Groq and NVIDIA NIM are reached as `provider: openai` with a custom base URL —
they are **not** new provider enum values. The pool is selected by a sentinel
env-var *name*:

```yaml
llm:
  provider: openai
  api_key_env: __SENTINELGATE_SHARED_GROQ_NIM_POOL__   # sentinel NAME, not a real var
  scope: planning_and_raw_content
  raw_content_tradeoff_acknowledged: true
```

Secrets: `GROQ_API_1`, `GROQ_API_2`, `GROQ_API_3`, `NVIDIA_NIM_API_KEY`.

- **Raw `docker run` (Path B):** forward all four with `-e GROQ_API_1 -e
  GROQ_API_2 -e GROQ_API_3 -e NVIDIA_NIM_API_KEY`.
- **Composite Action (Path A):** leave `llm-api-key-env` empty (the sentinel
  lives in the config) and forward the four names with
  `extra-env-vars: GROQ_API_1,GROQ_API_2,GROQ_API_3,NVIDIA_NIM_API_KEY`, wiring
  all four through the step's `env:`. `llm-api-key-env` alone only forwards the
  one name it is set to — which is exactly why `extra-env-vars` exists.

### Fork pull requests fail closed, not skip-green

Under a plain `pull_request` trigger (this page never uses
`pull_request_target`), a pull request from a fork **does not receive repository
secrets**. The BYOK env var is therefore empty on a fork PR. Both workflows
above handle this with an early, cheap **"Require the BYOK secret(s)"** step
that `exit 1`s when the key is missing.

That is deliberate. A gate that quietly went green on a fork PR because it never
actually scanned anything is fail-open — the one behaviour the exit-code
contract exists to prevent. Failing closed means a fork PR cannot merge on a
green check it never earned. To get a real verdict, a maintainer brings the
PR's commits onto a branch in the base repository and opens a **same-repo** PR
to `main` — a same-repo `pull_request` run does receive the secrets — rather
than re-running the fork PR itself, which would still have none. (Path B also
defines `workflow_dispatch`, so a maintainer can instead trigger it manually on
that branch; Path A as written has no `workflow_dispatch` trigger.)

---

## Reading the result

Three places, in increasing detail:

1. **The step status.** In Path A the Action step goes red on any non-zero
   exit; in Path B the final "Fail the job" step does. A green job means the
   gate returned exit `0` / `pass`.
2. **The job summary.** Both workflows write the verdict to
   `$GITHUB_STEP_SUMMARY` (visible on the run's summary page); Path B also
   records the exit code and lists the Juice Shop challenges the scan solved. The
   composite Action writes no summary of its own — Path A's "Summarise the
   verdict" step adds one, reading the verdict from the evidence report (not from
   the Action's step outputs, which are unavailable — see the Outputs caveat).
3. **The uploaded evidence report.** The full JSON report
   (`api/evidence_report.schema.json`) is uploaded as an artifact —
   `sentinelgate-evidence` from the Action, `sentinelgate-juiceshop-evidence`
   in Path B. It contains the per-class findings, each Verifier verdict
   (`confirmed_exploitable` / `not_exploitable` / `inconclusive`), the telemetry
   each confirmation rests on, and — for an `inconclusive` run — the
   `inconclusive_reason`. Download it from the run page to see *why* the gate
   decided what it did.

---

## Limitations and overhead

Honest notes, all confirmed against the project's real files:

- **This is heavier than a static scan.** Every run stands up a live target and
  an egress proxy, then runs multi-agent exploitation under an LLM budget
  (default `max_wall_clock_seconds: 2400`). On a cold GitHub-hosted runner there
  is no warm Docker cache, so image pulls add minutes on top. Size
  `timeout-minutes` around the budget plus bring-up, and raise both together.
- **Hosted runners cannot use the local LLM.** There is no Ollama on
  `ubuntu-latest`, so `llm.provider: local` is not an option there — you must
  supply a cloud BYOK key. RAG grounding also calls a local embedding model and
  degrades gracefully to none on a hosted runner (documented, non-fatal).
- **Provider must match the deployed guardrail policy.** Under the published
  images' default policy, cloud opt-in is enabled for `provider: openai` only
  (Groq/NVIDIA NIM included, since they route as `openai`). A request with
  `provider: anthropic` is rejected with `422` against that policy.
- **Telemetry wiring is mandatory for a confident verdict.** If the scanner
  cannot read the proxy's flow log — because `flows-root` / `SENTINELGATE_FLOWS_ROOT`
  was not wired, or the uid-1000 chown was skipped — the Verifier has no
  evidence to confirm against and most non-confirmed findings land as
  `inconclusive` (`telemetry_failure`), which fails the build. Fix the wiring
  rather than suppressing the exit code.
- **The published images allowlist the bundled sandbox targets only.** The
  mitmproxy image ships an allowlist covering `juice-shop` and `dvwa`, and the
  backend resolves `target.ref` against exactly those known target ids (an exact
  or unambiguous match); anything else returns `404 target_not_found` at scan
  submission and the proxy blocks the out-of-allowlist host. Pointing the gate
  at your own application is therefore **not** a drop-in `ref: myapp:3000` — it
  requires registering that app in the guardrail policy's `target_allowlist` and
  the proxy allowlist, which is a deployment concern beyond this page.
- **The composite Action's image tag is a placeholder** pending publication
  (`ghcr.io/sentinelgate/sentinelgate:latest`), and the Action itself is not yet
  published as `sentinelgate/sentinelgate-action@vX`. Until then, use `uses: ./`
  with the image pre-step shown in Path A, or call the published
  `0xp0p3ye/sentinelgate:latest` image directly as in Path B.
- **The composite Action's outputs are not wired yet.** `action.yml` declares
  `gate_verdict` / `exit_code` / `evidence_report_path` with descriptions but no
  `value:` mappings, so a caller reads them empty (a composite action needs
  `value: ${{ steps.<id>.outputs.<name> }}` to export them). Gating is
  unaffected — the step's own exit code still propagates — but read the verdict
  from `$RUNNER_TEMP/sentinelgate-evidence.json` rather than the step outputs
  until `action.yml` is fixed. Path B mirrors the shape of the project's real
  validation run.
