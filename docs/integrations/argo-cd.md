# Argo CD (GitOps) & Argo Workflows

SentinelGate is a **dynamic** web-application security gate. Unlike a static
scanner such as Trivy — which inspects an image, filesystem, or SBOM for
known-CVE matches without running anything — SentinelGate spins up a team of
LLM-driven exploit agents that **detonate real payloads** (SQLi, XSS, RCE,
upload/traversal) against a **live, running** copy of the target app inside a
sandbox, and an independent Verifier confirms exploitability **only from
captured telemetry** (the mitmproxy flow log), never from an agent's own
self-report. It ships Trivy-style as a single container with a CLI and an exit
code, so it embeds anywhere that can run a container — but because it needs the
target *running* and a proxy *capturing traffic*, it is heavier to wire into
Kubernetes than a "scan the artifact" step.

This page is about Argo CD specifically, which is the trickiest fit of the
supported platforms. For the shared contract that every integration relies on
(the full CLI surface, config schema, exit codes, and BYOK key modes), see
[`docs/integrations/README.md`](./README.md) and
[`docs/api-contract.md`](../api-contract.md); this page keeps those parts brief
and focuses on the Kubernetes/GitOps wiring.

---

## Read this first: Argo CD is not the right place for the *primary* gate

**Gate the image in pre-deployment CI, before Argo CD ever sees it.** The
cleanest, cheapest, and most honest place to run SentinelGate is a CI pipeline
(GitHub Actions, Jenkins, GitLab CI) that scans the built image and **fails the
build on anything but a clean pass**, so a blocked build never produces an image
tag/digest for Argo CD to sync. Those platforms are purpose-built CI runners:
they can stand up the live sandbox and run containers as a normal step. See the
other pages under [`docs/integrations/`](./README.md) for those, and
[`evaluation/results/juiceshop-validation-workflow.yml`](../../evaluation/results/juiceshop-validation-workflow.yml)
for a complete, working end-to-end GitHub Actions example.

Argo CD is a GitOps **continuous delivery** tool: it reconciles a cluster to the
manifests in Git. It is **not a CI runner**. There is no native "run this
container and gate on its exit code" step the way a CI job has. So SentinelGate
does **not** drop into Argo CD as a simple scan step — making it work means
standing up the live target + the mitmproxy telemetry bridge as Kubernetes
workloads and orchestrating them by hand.

Treat an Argo CD integration as **defence in depth** — a second gate at the
cluster boundary for teams whose build and deploy are decoupled (e.g. an image
promoted by one team, synced by another) — not as a replacement for the CI gate.

---

## Prerequisites

- **The published images**, pullable by your cluster's nodes:
  - `0xp0p3ye/sentinelgate:latest` — the scanner. Its entrypoint is
    `["python3","/app/cli.py"]`, so container `args` are passed straight to the
    CLI (you append `scan ...`).
  - `0xp0p3ye/sentinelgate-mitmproxy:latest` — the egress/telemetry bridge.
    Required: it is the only network path to the target *and* the source of the
    JSONL evidence the Verifier reads.

  > Pin these by digest (`image@sha256:...`) in production as standard
  > supply-chain hygiene. (Note: this repo's
  > own [`action.yml`](../../action.yml) and
  > [`.github/workflows/ci-cd.yml`](../../.github/workflows/ci-cd.yml) reference
  > an unpublished placeholder tag, `ghcr.io/sentinelgate/sentinelgate:latest`,
  > that those workflows `docker build` locally. In a cluster you cannot build
  > locally onto a node, so use the published Docker Hub images above — which is
  > what the canonical
  > [`evaluation/results/juiceshop-validation-workflow.yml`](../../evaluation/results/juiceshop-validation-workflow.yml)
  > uses for its real run.)

- **A cloud BYOK LLM key.** The zero-config `local` provider uses on-box Ollama,
  which does not exist in a cluster pod — so, exactly like a hosted CI runner, a
  Kubernetes run **must** use a cloud/BYOK key. The key comes from a Kubernetes
  `Secret`, injected as an env var; the config only ever names the env var, never
  the value.

- **The ability to run multi-container pods** with shared volumes, plus a
  namespace you are willing to detonate exploit payloads in (see
  [Safety](#safety-you-are-detonating-exploits-inside-your-cluster)).

- **Kubernetes 1.29+** is strongly recommended, for native sidecar containers
  (GA in 1.33). See the sidecar note in the Job skeleton below for why.

---

## How the gate result maps to pass / fail

The scanner's **exit code is the whole contract** — the Job's success/failure is
the gate. Per [`docs/api-contract.md`](../api-contract.md) §4:

| Exit code | `gate_verdict` | Meaning |
|---|---|---|
| `0` | `pass` | Clean. The Job succeeds; Argo CD proceeds. |
| `1` | `block` | A confirmed exploit. Fail. |
| `2` | `inconclusive` | The gate could not finish cleanly. **Fail — treat exactly like `1`.** |

**The only exit code that may pass is `0`.** Everything else blocks — not only
`1` and `2`, but any abnormal termination the exit code can't express (OOM kill
`137`, a crash, an image that won't start, an unreachable backend, a report that
fails schema validation). This is fail-closed by design. In Kubernetes terms:
set `backoffLimit: 0` and let a non-zero scan fail the Job; **never** wrap the
scan in `|| true`, a `continue-on-error`, or a `retryStrategy` that could turn a
block or an inconclusive into a green sync.

---

## Pattern A — Argo CD `PreSync` resource hook (the primary Argo CD pattern)

Argo CD [resource hooks] let you run a Kubernetes `Job` at a defined point in a
sync. A `Job` annotated `argocd.argoproj.io/hook: PreSync` runs **before** the
Application's manifests are applied; **if the Job fails, Argo CD aborts the
sync**. That exit-code-to-sync-outcome mapping is exactly the gate we want.

### The ordering trap you must design around

A `PreSync` hook runs **before the new manifests are applied**, so a hook that
points at "my app's Service" would scan the **currently-running (old) version**,
not the version being deployed. Pick one of these so you actually gate the right
build:

- **(A) Scan the to-be-deployed image, stood up by the hook** — have the hook
  create that exact image as its own short-lived pod behind a ClusterIP `Service`
  (shown below), and point the scan at it. This is a true pre-sync gate: you
  detonate against precisely the build about to ship.
- **(B) Hook on a *promotion* Application** — have a separate *staging* Argo CD
  Application that syncs the new version first, and put the `PreSync` hook on the
  *production* Application so it scans the already-running staging deployment
  before prod syncs.
- **(C) `PostSync` on staging = detect, not prevent.** A `PostSync` hook on a
  staging Application scans after it goes live — useful as an alarm, but it does
  **not** stop the bad version from having been deployed to staging. Only `PreSync`
  (A or B) actually gates.

The skeleton below uses **(A)** with the bundled OWASP Juice Shop demo target,
because that works against the published image unchanged (see the allowlist
callout after it).

### The hook Job

Four objects: a `ConfigMap` holding the SentinelGate target config; a `Deployment`
+ ClusterIP `Service` for the **target** (its own pod — *not* a sidecar in the Job,
see the private-address callout below); and the `PreSync` `Job` that runs the proxy
+ scanner. **The `ConfigMap`, `Deployment`, and `Service` must each be a `PreSync`
hook at an earlier sync-wave than the Job** — a plain (non-hook) resource is only
applied in the later *Sync* phase, so a `PreSync` Job would otherwise start before
its config/target exists (first sync) or mount the *previous* revision's config
(later syncs, binding the scan to the wrong `image_digest`). Argo CD applies each
wave and waits for it to be **Healthy** before the next, so the wave -1 target
`Deployment` is ready before the wave 0 Job runs. The `Secret` named
`sentinelgate-byok` (your BYOK keys — see [Prerequisites](#prerequisites)) must
already exist in this namespace; create it out-of-band, since a `secretKeyRef` is
resolved when the Job pod is created.

```yaml
# sentinelgate-config.yaml — the sentinelgate.yml target config, as a ConfigMap.
# It is itself a PreSync hook, one wave BEFORE the Job, so it exists when the Job runs.
apiVersion: v1
kind: ConfigMap
metadata:
  name: sentinelgate-config
  namespace: sentinelgate-sandbox                    # same dedicated namespace as the Job below
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/sync-wave: "-1"               # applied before the Job (wave 0)
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
data:
  sentinelgate.yml: |
    target:
      ref: "juice-shop"            # MUST resolve against the image's baked allowlist (see below)
      name: "OWASP Juice Shop (Argo CD PreSync demo)"
    # rce intentionally excluded for Juice Shop: it has no true OS-command-injection
    # surface in scope, so requesting it only yields a guaranteed inconclusive finding.
    # This matches evaluation/results/juiceshop-validation-workflow.yml.
    vuln_classes: [sqli, xss, upload_traversal]
    llm:
      provider: openai             # must match the deployed guardrail policy's provider
      api_key_env: __SENTINELGATE_SHARED_GROQ_NIM_POOL__   # sentinel NAME -> use the key pool
      scope: planning_and_raw_content          # required for the cloud exploit-gen path
      raw_content_tradeoff_acknowledged: true  # required alongside the scope above
    budget: { max_steps: 80, max_tokens: 220000, max_wall_clock_seconds: 2400 }
    confidence_threshold: 0.7
    confidence_review_floor: 0.05
    # No git checkout lives in this pod, so $GITHUB_SHA / `git rev-parse` cannot
    # supply a build id. Provide image_digest instead (pattern ^sha256:[0-9a-f]{64}$);
    # template the real value in with Kustomize / Helm / Argo CD Image Updater.
    # A MISSING build id is refused by the CLI before it even calls the backend; a
    # MALFORMED one is rejected at POST /scans with 422 -- either way exit 2, gate blocks.
    image_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    # dashboard_report_url: http://sentinelgate-dashboard.ci.svc/report   # optional; see below
---
# The live target, in its OWN pod + ClusterIP Service -- deliberately NOT a sidecar
# in the Job. The proxy's SSRF guard rejects a target that resolves to loopback or
# to the scan pod's own IP (both are on its self/egress denylist -- policy_core.py
# discover_self_ips / discover_default_route_subnets), so the only private address
# that passes is a ClusterIP in the service CIDR. Also a PreSync hook at wave -1:
# Argo CD applies each wave and waits for it to be Healthy before the next, so this
# Deployment's pod is READY before the wave-0 Job starts (no startup race).
apiVersion: apps/v1
kind: Deployment
metadata:
  name: juice-shop
  namespace: sentinelgate-sandbox
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/sync-wave: "-1"
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
spec:
  replicas: 1
  selector: { matchLabels: { app: juice-shop } }
  template:
    metadata:
      labels: { app: juice-shop }
    spec:
      containers:
        - name: juice-shop     # the live target (swap for YOUR app's image — see the allowlist callout)
          image: bkimminich/juice-shop:v20.3.0
          env:
            - { name: NODE_ENV, value: "unsafe" }   # disables Juice Shop's container safetyMode
          ports:
            - { containerPort: 3000 }
          readinessProbe:        # Argo waits for this to pass (Deployment Healthy) before the wave-0 Job
            tcpSocket: { port: 3000 }
            periodSeconds: 5
            failureThreshold: 60 # Juice Shop can take a while to boot
---
apiVersion: v1
kind: Service
metadata:
  # MUST be named exactly "juice-shop": the image's baked allowlist resolves the
  # target id "juice-shop" to http://juice-shop:3000, so the proxy looks up that name.
  name: juice-shop
  namespace: sentinelgate-sandbox
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/sync-wave: "-1"
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
spec:
  # A normal ClusterIP passes the proxy's SSRF guard: it is not a self IP and not in
  # the scan pod's own subnet. One caveat -- your cluster's service CIDR must be
  # private (typically RFC1918; a non-private service range is rejected by
  # is_sandbox_eligible_address, so check yours). Because the target is a SEPARATE
  # pod, proxy -> ClusterIP -> target is an ordinary Service hop, not a
  # pod-reaches-itself hairpin (which many CNIs drop).
  selector: { app: juice-shop }
  ports:
    - { port: 3000, targetPort: 3000 }
---
apiVersion: batch/v1
kind: Job
metadata:
  name: sentinelgate-presync
  # A hook lands in the Application's DESTINATION namespace by default -- under
  # option (B) that is prod. Pin a dedicated sandbox namespace explicitly (it must
  # be permitted by the AppProject, and the ConfigMap/Secret above must live there
  # too). See the Safety section.
  namespace: sentinelgate-sandbox
  annotations:
    argocd.argoproj.io/hook: PreSync
    argocd.argoproj.io/sync-wave: "0"                # runs after the wave -1 objects (ConfigMap + target)
    # Keep a FAILED hook Job (and its logs) around for inspection; it is deleted
    # only when the next sync creates its replacement. Do NOT use HookSucceeded
    # here — that deletes the one thing you need to debug a block.
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
spec:
  backoffLimit: 0                  # fail-closed: never retry a block/inconclusive into a pass
  activeDeadlineSeconds: 3000      # must exceed budget.max_wall_clock_seconds (2400)
                                   # + the CLI's ~120s poll buffer + container startup.
                                   # Exceeding it fails the Job — which is also fail-closed.
  template:
    spec:
      restartPolicy: Never
      securityContext:
        fsGroup: 1000              # the k8s equivalent of `chown 1000:1000` on the flow-log dir:
                                   # the mitmproxy image runs as uid 1000 and CRASHES (exit 1,
                                   # fail-closed) if it cannot write its flow log. Without this
                                   # the proxy sidecar crash-loops and the scan degrades to
                                   # inconclusive. See README.md "Running the full stack" step 3.
      # No hostAliases, and NO juice-shop sidecar in this pod. The target is the
      # SEPARATE pod behind the `juice-shop` ClusterIP Service above: the proxy's
      # SSRF guard rejects a target that resolves to loopback or to this pod's own
      # IP, so the proxy must reach it over a ClusterIP, resolved by cluster DNS.
      # See the private-address callout after this manifest.

      # --- Native sidecar (initContainer with restartPolicy: Always) -----------
      # Only the PROXY is co-located with the scanner. Why a native sidecar and not
      # a plain `container`: a classic sidecar runs forever, so a Job pod with the
      # proxy as an ordinary container would NEVER reach Completed (the proxy never
      # exits) and the Job would hang. A native sidecar (k8s 1.29+, GA 1.33) does
      # not block Job completion: the kubelet tears it down once the main container
      # exits. Its startupProbe also gates the main container, so the scan never
      # starts against an unready proxy. (The target's readiness is handled
      # separately — Argo waits for the wave -1 Deployment to go Healthy first.)
      initContainers:
        - name: mitmproxy          # the egress bridge + telemetry capture (sole path to target)
          image: 0xp0p3ye/sentinelgate-mitmproxy:latest
          restartPolicy: Always    # <- native sidecar
          volumeMounts:
            - { name: flows, mountPath: /flows }   # the image writes its JSONL flow log here
          startupProbe:
            tcpSocket: { port: 8080 }
            periodSeconds: 5
            failureThreshold: 30

      # --- The scan itself. The Job completes when THIS container exits. --------
      containers:
        - name: sentinelgate
          image: 0xp0p3ye/sentinelgate:latest
          args:
            - scan
            - --config
            - /config/sentinelgate.yml
            - --output-json
            - /tmp/evidence.json
            - --llm-provider
            - openai
            - --llm-api-key-env
            - __SENTINELGATE_SHARED_GROQ_NIM_POOL__
          env:
            # Point the scanner at the SAME shared volume the proxy writes to, at
            # THIS container's mount path for it. Without it, non-confirmed
            # findings degrade to inconclusive_reason=telemetry_failure.
            - { name: SENTINELGATE_FLOWS_ROOT, value: /sentinelgate-flows }
            # The round-robin BYOK pool (3 Groq keys + 1 NVIDIA NIM key) the
            # published image's default guardrail policy expects. Names only here;
            # the actual secrets live in the `sentinelgate-byok` Secret.
            - { name: GROQ_API_1, valueFrom: { secretKeyRef: { name: sentinelgate-byok, key: GROQ_API_1 } } }
            - { name: GROQ_API_2, valueFrom: { secretKeyRef: { name: sentinelgate-byok, key: GROQ_API_2 } } }
            - { name: GROQ_API_3, valueFrom: { secretKeyRef: { name: sentinelgate-byok, key: GROQ_API_3 } } }
            - { name: NVIDIA_NIM_API_KEY, valueFrom: { secretKeyRef: { name: sentinelgate-byok, key: NVIDIA_NIM_API_KEY } } }
          volumeMounts:
            - { name: flows, mountPath: /sentinelgate-flows }
            - { name: config, mountPath: /config, readOnly: true }

      volumes:
        - name: flows
          emptyDir: {}             # shared proxy<->scanner flow-log dir; fsGroup above makes it writable
        - name: config
          configMap: { name: sentinelgate-config }
```

### Mapping the Job to the sync outcome

- The scanner exits `0` → the `sentinelgate` container succeeds → the Job
  succeeds → Argo CD proceeds with the sync.
- The scanner exits `1`, `2`, or dies abnormally → the Job fails (there is no
  retry, `backoffLimit: 0`) → Argo CD marks the `PreSync` hook failed and the
  **sync operation fails**; the new manifests are not applied.
- `hook-delete-policy: BeforeHookCreation` keeps the failed Job's pod and logs
  for inspection; it is replaced only on the next sync attempt.

### What's genuinely more involved in Kubernetes (be honest with yourself)

None of this is a one-line scan step. The real wiring cost:

- **The bundled image only knows two targets.** The scanner's allowlist is baked
  in from
  [`guardrails/default_config.json`](../../guardrails/default_config.json) and is
  loaded with no override path — it resolves **only** `juice-shop`
  (`http://juice-shop:3000`) and `dvwa` (`http://dvwa:80`). A `target.ref` that
  doesn't resolve is rejected at `POST /scans` with `404` → exit `2`. The proxy
  enforces its **own** allowlist independently (defence in depth), from
  `/config/allowlist.json` (`SENTINELGATE_ALLOWLIST_PATH`); the published proxy
  image ships the same two bundled entries, which is why the demo needs no
  allowlist mount. **To gate your own app you must (1) build your own scanner
  image carrying your allowlist entry** (its `target_id` + `base_url`) — the
  backend has no mount/env override for this — **and (2) mount a matching
  `allowlist.json` into the proxy**, then make that `base_url`'s host resolve to
  where the app runs (a `Service` of that name — see the private-address callout
  for why a `hostAlias` to loopback or a same-pod sidecar does **not** work). This
  is the single biggest "it's not turnkey" item.
- **Your target must resolve to a private address that is NOT loopback or the scan
  pod's own IP.** For a `sandbox-private` target (what the bundled entries are) the
  proxy accepts a resolved IP only if it is private/loopback/link-local **and** not
  on its self/egress denylist
  ([`telemetry/mitmproxy/addons/policy_core.py`](../../telemetry/mitmproxy/addons/policy_core.py),
  `evaluate_destination`). That denylist is seeded with `127.0.0.1`/`::1`
  (`discover_self_ips`, to stop a proxied request reaching the proxy's own `:8081`
  control surface) and with the subnet of any egress-capable interface
  (`discover_default_route_subnets`), both checked **before** the private/loopback
  rule. In a single pod that rules out the obvious shortcut: `127.0.0.1` is a self
  IP and the pod's own IP is both a self IP and inside its connected subnet, so **a
  same-pod sidecar target, reached over loopback or the pod IP, is denied by the
  proxy's own SSRF guard.** The one private address that passes is a ClusterIP
  `Service` (not a self IP, not in the pod's subnet, and private — your service CIDR
  is typically RFC1918, but check it: a non-private range is rejected) — so the
  target sits in its own pod behind a `Service` named to match the allowlist entry
  (`juice-shop`), resolved by cluster DNS. Never a loopback `hostAlias`.
- **The proxy/flows volume.** The flow log is shared through an `emptyDir` the
  proxy writes at `/flows` and the scanner reads at `/sentinelgate-flows`
  (`SENTINELGATE_FLOWS_ROOT`). It only works if the volume is writable by uid
  1000 **before** the proxy starts — hence `fsGroup: 1000` (or an initContainer
  that `chown -R 1000:1000`s it). Get this wrong and the proxy crash-loops,
  fail-closed, and the scan comes back `inconclusive`.
- **Networking.** The scanner and the mitmproxy sidecar share the pod's network
  namespace, so the scanner reaches the proxy on `127.0.0.1:8080` with no extra
  config — the same loopback relationship the validation workflow gets from
  `--network host` (and this scanner→proxy loopback is the proxy's *listen* side,
  not subject to its upstream SSRF guard). The proxy reaching the target is the
  part that needs the ClusterIP `Service` + DNS wiring above.
- **Build identity.** No git checkout exists in the pod, so set `image_digest`
  (`^sha256:[0-9a-f]{64}$`) in the config, templated from your render tool.
- **No artifact upload.** A pod has nowhere to drop the evidence JSON by default.
  For durable evidence, set `dashboard_report_url` in the config (it POSTs the
  report) and/or write `--output-json` to a mounted volume. A failed POST never
  changes the gate decision (api-contract §4).
- **Only three containers.** Target (its own pod) + proxy + scanner (the Job pod) —
  no Qdrant/Postgres/Redis, no Docker socket, no `privileged`. (RAG grounding, which
  calls Ollama, degrades gracefully to none on a cloud runner; that is expected, not
  a bug.)
- **Scan overhead.** This is a minutes-long detonation (budget up to 2400s), not
  a sub-second static scan. Size `activeDeadlineSeconds` and your sync timeouts
  accordingly, and expect each sync gated this way to pay that cost.

---

## Pattern B — Argo Workflows (if you run CI-style pipelines in-cluster)

[Argo Workflows] is a different product (commonly paired with Argo CD) for
running pipeline DAGs as Kubernetes pods. It is a more natural fit than Argo CD
hooks, because a Workflow step **fails the workflow when its container exits
non-zero** — the exit-code contract works out of the box — and Argo's
`sidecars:` field runs the proxy alongside the step, with the executor
killing the sidecar when the `main` container exits (so the Job-sidecar
completion problem of Pattern A does not arise here).

One difference to design around: Workflow `sidecars` start **concurrently** with
`main`, with **no startup ordering** (there is no `startupProbe` gate like
Pattern A's native sidecars). So the scanner must wait for the proxy to come up
before it starts, or it races an unready proxy — the wrapper below does that with
a short readiness loop, then `exec`s the CLI so its exit code is the step's.

```yaml
apiVersion: argoproj.io/v1alpha1
kind: WorkflowTemplate
metadata:
  name: sentinelgate-gate
spec:
  entrypoint: scan
  # Same allowlist/private-IP constraints as Pattern A: the target is NOT a sidecar
  # here either. It runs as its own pod behind the `juice-shop` ClusterIP Service
  # (the same Deployment + Service as Pattern A -- apply them yourself first; see the
  # note below the manifest), because the proxy's SSRF guard
  # rejects a target that resolves to loopback or to this pod's own IP. The step
  # reaches the target by cluster DNS -> ClusterIP; no hostAliases.
  templates:
    - name: scan
      securityContext:
        fsGroup: 1000              # same uid-1000 flow-log requirement as Pattern A
      volumes:
        - name: config
          configMap: { name: sentinelgate-config }
        - name: flows
          emptyDir: {}               # shared proxy<->scanner flow log (fsGroup makes it writable)
      sidecars:
        # Only the proxy is a sidecar; the target is the separate `juice-shop`
        # ClusterIP Service (same Deployment + Service as Pattern A), reached by DNS.
        - name: mitmproxy
          image: 0xp0p3ye/sentinelgate-mitmproxy:latest
          volumeMounts:
            # ONLY /flows. Do NOT use `mirrorVolumeMounts: true` here: that would also
            # inherit the step's `config` ConfigMap at /config and shadow the proxy image's
            # baked-in /config/allowlist.json (SENTINELGATE_ALLOWLIST_PATH), leaving the proxy
            # with an EMPTY allowlist -- fail-closed, so it then 403s every request and the scan
            # can never reach the target. (sentinelgate_policy.py _reload_allowlist.)
            - { name: flows, mountPath: /flows }   # the proxy writes its JSONL flow log here
      container:
        image: 0xp0p3ye/sentinelgate:latest
        command: ["sh", "-c"]
        args:
          # Wait for the proxy (no sidecar startup ordering), then exec the CLI so
          # its exit code becomes the step's exit code. python3 + sh both ship in
          # the scanner's python:3.11-slim base.
          - |
            for i in $(seq 1 60); do
              python3 -c "import socket; socket.create_connection(('127.0.0.1', 8080), 2)" 2>/dev/null && break
              sleep 2
            done
            exec python3 /app/cli.py scan --config /config/sentinelgate.yml --output-json /tmp/evidence.json
        env:
          - { name: SENTINELGATE_FLOWS_ROOT, value: /flows }
          - { name: GROQ_API_1, valueFrom: { secretKeyRef: { name: sentinelgate-byok, key: GROQ_API_1 } } }
          - { name: GROQ_API_2, valueFrom: { secretKeyRef: { name: sentinelgate-byok, key: GROQ_API_2 } } }
          - { name: GROQ_API_3, valueFrom: { secretKeyRef: { name: sentinelgate-byok, key: GROQ_API_3 } } }
          - { name: NVIDIA_NIM_API_KEY, valueFrom: { secretKeyRef: { name: sentinelgate-byok, key: NVIDIA_NIM_API_KEY } } }
        volumeMounts:
          - { name: config, mountPath: /config, readOnly: true }
          - { name: flows, mountPath: /flows }
```

Unlike Pattern A, this `WorkflowTemplate` does **not** create the target. Apply the
same `juice-shop` `Deployment` + ClusterIP `Service` from Pattern A into the
workflow's namespace yourself first (`kubectl apply`, **without** the
`argocd.argoproj.io/*` hook annotations — those only mean anything during an Argo CD
sync), so the standing `juice-shop` Service exists before you submit the workflow.

Do **not** add a `retryStrategy` to this step — retrying a `block`/`inconclusive`
is a fail-open pattern. The non-zero exit should fail the workflow, full stop.

---

## Why a hook/staging scan, and not an admission webhook (vs. Trivy)

Trivy's in-cluster story is [`trivy-operator`], which continuously scans
workloads and writes `VulnerabilityReport` CRDs you can inspect or gate on; teams
layer *admission blocking* on top of those reports with a policy engine such as
Kyverno or OPA Gatekeeper, rejecting a Pod whose image carries disallowed CVEs.

That model works for Trivy because it is **static**: it can decide from the image
artifact alone, synchronously, in the moment an admission webhook has (milli-
seconds to a couple of seconds). SentinelGate cannot be an admission webhook:

- It needs the app **actually running** and a proxy capturing traffic — there is
  nothing to detonate against at admission time, when only a static artifact
  exists.
- It runs for **minutes** (a budgeted, multi-agent detonation), far longer than
  an admission review can block for.

So the right fit is a point in the pipeline where the app can **run**: a
`PreSync` hook that stands up a live sandbox (Pattern A), a scan of a
freshly-synced **staging** deployment before promotion (Pattern A, option B), or
an in-cluster **Argo Workflows** step (Pattern B). Think of it as the CD-side
analogue of OWASP ZAP's DAST baseline, not of a Trivy image scan.

---

## What a failing gate looks like

The scanner prints one structured summary line on stdout. A block:

```
SentinelGate: gate_verdict=block scan_id=1f3c... target='OWASP Juice Shop (Argo CD PreSync demo)' 3 finding(s) evidence=/tmp/evidence.json
```

A misconfiguration — e.g. a `target.ref` the image's allowlist doesn't know —
surfaces as an inconclusive (exit `2`) with a line like:

```
sentinelgate: POST /scans was rejected: 404 ...
```

On the Argo side, either of those appears as: the `sentinelgate-presync` hook
**Job: Failed**, and therefore the **sync operation: Failed** (Pattern A); or the
workflow step **Failed**, failing the workflow (Pattern B). The new version is
not applied. A `block` against an intentionally vulnerable target like Juice Shop
is the gate *working*, not the manifest being broken.

---

## Safety: you are detonating exploits inside your cluster

SentinelGate fires real SQLi/XSS/RCE/upload payloads at the target. The sandbox
design ([`sandbox/ISOLATION.md`](../../sandbox/ISOLATION.md)) assumes Docker
`--internal` networks and plain container isolation (`sandbox_isolation.level` is
only ever `container` or `none` — there is no gVisor/Firecracker/kernel
guarantee). Mapping that onto Kubernetes has two sharp edges:

- **The scanner and proxy co-locate; the target does not.** In the layout above
  the target always runs in its own pod behind the `juice-shop` Service (the
  proxy's SSRF guard leaves no working single-pod option — see the private-address
  callout), so the app you are detonating does **not** share `localhost` with the
  scanner's own unauthenticated, loopback-bound in-process API or the proxy's
  `:8081` UI. That matches the Docker design, which put the target on a separate
  `--internal` network. Wrap the target pod in a `NetworkPolicy` (ingress only from
  the scanner/proxy pod; **deny all egress** from the target so a successful RCE
  can't pivot).
- **You cannot blanket-deny egress on the *scan* pod.** `NetworkPolicy` is
  per-pod, and the scanner needs outbound access to its cloud LLM provider
  (Groq/NVIDIA NIM) — a default-deny egress rule on the scan pod would break the
  scan itself. Put the deny-egress policy on the **target** pod, not the scanner.

Also: run the hook Job / workflow in a **dedicated namespace** (pinned
explicitly, as in the manifest — hooks otherwise land in the Application's
destination namespace, which under option B is prod), never alongside sensitive
workloads; keep the scanner pod unprivileged with no Docker/CRI socket mounted;
and remember all of this only holds if your CNI actually enforces `NetworkPolicy`.

---

## Limitations summary

- Argo CD is CD, not CI: this is defence-in-depth, not the primary gate. Gate in
  CI first.
- A `PreSync` hook scans the *old* version unless you stand the new image up as
  its own Service-backed pod in the hook (option A) or scan an already-synced
  staging app (option B); the ConfigMap, target `Deployment`, and `Service` all
  need to be `PreSync` hooks too, or they won't exist when the Job runs.
- The target can't be a same-pod sidecar: the proxy's SSRF guard rejects loopback
  and the scan pod's own IP, so the target must sit behind a ClusterIP `Service`
  named to match the allowlist entry (`juice-shop`).
- The published image's allowlist knows only the bundled `juice-shop`/`dvwa`
  targets; gating your own app needs a custom scanner image carrying your
  allowlist entry, plus a matching `allowlist.json` mounted into the proxy.
- Flow-log telemetry depends on a uid-1000-writable shared volume (`fsGroup:
  1000`); the proxy fails closed without it, degrading results to `inconclusive`.
- Long, resource-heavy scans (minutes, not seconds) — size timeouts accordingly.
- No local Ollama in a cluster → a cloud BYOK key is mandatory.

[resource hooks]: https://argo-cd.readthedocs.io/en/stable/user-guide/resource_hooks/
[Argo Workflows]: https://argo-workflows.readthedocs.io/
[`trivy-operator`]: https://aquasecurity.github.io/trivy-operator/
