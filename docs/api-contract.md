# SentinelGate API Contract (Phase 0)

This is the frozen Phase 0 contract. `api/openapi.yaml` (OpenAPI 3.1) and
`api/evidence_report.schema.json` (JSON Schema, Draft 2020-12) are the
normative sources; this document explains them for humans and states the
rules that span files (the gate-verdict derivation and the CLI exit-code
contract) in one place. `api/dashboard_post.schema.json` covers the one
contract that lives outside this API: what the CLI POSTs to the separate,
reporting-only dashboard service.

If this document and the schema/spec files ever disagree, the schema/spec
files win — fix this document.

## 1. Endpoints

All three live in `api/openapi.yaml`, served by the FastAPI backend the
CLI/Docker image runs locally for the duration of one scan.

| Endpoint | Purpose | Key responses |
|---|---|---|
| `POST /scans` | Trigger a scan against a target definition. | `201` + `Location` header + `ScanStatus` body (status=queued). `404` if `target.ref` doesn't resolve. `422` on validation failure. `503` if the scan queue can't accept new work. |
| `GET /scans/{scan_id}` | Poll status; cheap, no findings/telemetry. | `200` + `ScanStatus`. `404` if unknown. |
| `GET /scans/{scan_id}/evidence` | Fetch the full evidence report. | `200` + full report (`evidence_report.schema.json`) once terminal. `202` + `Retry-After` while still queued/running. `404` if unknown. |

Notes:
- There is no `GET /scans` list endpoint. Scan history is a dashboard
  concern (see §5) — this backend is not queried for history, only for one
  scan's own status/evidence.
- `ScanStatus.gate_verdict` is null until the scan is terminal
  (`completed`/`failed`), and `status=failed` always carries
  `gate_verdict=inconclusive` (never null) — a system failure is explicit,
  not ambiguous, even for a consumer that only reads `gate_verdict`.
- No authentication scheme is defined for calling this API (see §6). This
  is separate from the BYOK *LLM provider* key, which the API does handle
  (by reference only — see `LlmConfig` in the spec).

## 2. Evidence report — key fields

Full definition: `api/evidence_report.schema.json`. This is the single
source every other component (verifier, gate, CLI, dashboard) serializes or
deserializes against; `api/openapi.yaml` references it by `$ref` rather
than redeclaring it, so the two cannot drift apart.

- **`scan_id`, `target` (`name`/`ref`), `started_at`/`finished_at`** — identity
  and timing of the run.
- **`commit_sha` and/or `image_digest`** (at least one required) — identity of
  the *build* being gated, as distinct from `scan_id`. This matters because
  `POST /scans` mints a brand-new `scan_id` on every call: a human-in-the-loop
  review decision or a later recheck binds to `(commit_sha|image_digest,
  finding_id)`, never to `scan_id`, so the binding survives a re-run of the
  same build. See §3a and `guardrails/POLICY.md` §6.2.3–4.
- **`vuln_classes_requested`** — the classes this scan was asked to test.
  Every requested class must have at least one matching entry in
  `findings`, including on total failure (see next bullet) — a clean
  result is an explicit `not_exploitable` finding, never a silent absence.
  This is enforced structurally in the schema (`allOf`/`if`/`then` per
  class), not just documented in prose.
- **`findings[]`** — one entry per tested class (possibly more, one per
  distinct attempt). Each has `vuln_class`, `verdict`
  (`confirmed_exploitable` / `not_exploitable` / `inconclusive`),
  `confidence` (0–1, the *verifier's* confidence the telemetry actually
  demonstrates the verdict — not an LLM agent's self-reported confidence),
  `summary`, optional `affected_endpoint`, `telemetry_evidence[]`,
  `agent_type` (`static`/`dynamic`), and `review_status`
  (`not_applicable`/`reviewable`). **A `confirmed_exploitable` verdict
  requires at least one `telemetry_evidence` entry; a `not_exploitable`
  verdict requires `coverage_ref`** (a pointer to the mitmproxy coverage log
  proving this class's baseline payload set was actually sent) — both
  enforced in the schema. Together these make "verified via telemetry, not a
  guess" *and* "a clean result is never trusted without proof the agent
  actually looked" structural properties of the report, not claims about the
  pipeline that produced it (`guardrails/POLICY.md` §0/§2.5). A non-confirmed
  finding that cannot prove coverage is not expressible as `not_exploitable`
  at all — it must be `inconclusive` with `inconclusive_reason=
  coverage_not_proven` (§3a, rule R8).
- **`telemetry_evidence[]`** — each entry has a `type` (`canary_exfiltrated`,
  `dom_script_executed`, `out_of_band_callback`, `http_response`, or
  `filesystem_write`), a `timestamp`, and `raw_data_ref` — a *pointer* to
  the raw captured artifact (pcap/log/screenshot/DB row), never the raw
  data inlined. Rough mapping of class to the evidence types that can
  confirm it: SQLi — `canary_exfiltrated`, `http_response`,
  `out_of_band_callback` (blind). XSS — `dom_script_executed`,
  `canary_exfiltrated`, `out_of_band_callback`. RCE/command-injection —
  `out_of_band_callback`, `filesystem_write`, `canary_exfiltrated`.
  Upload/traversal — `filesystem_write`, `http_response`,
  `canary_exfiltrated`.
- **`agent_trace_ref`** — a pointer to the full LangGraph run trace. Not
  inlined; it's a debugging/audit artifact, not something a CI consumer
  needs to parse to gate a build.
- **`sandbox_isolation`** (`level`, `mechanism`, `targets`) — **`level` is
  `container` or `none`, never `kernel`.** This prototype isolates
  detonation targets with plain Docker containers only — there is no
  gVisor, Firecracker, or eBPF/Falco syscall telemetry anywhere in this
  system. `none` covers an external HTTP-oracle target (e.g. a hosted
  PortSwigger lab) with no isolation claim at all. Do not read any field in
  this report as implying a stronger (kernel/VM-level) guarantee than
  Docker itself provides — a future schema version would add a `kernel`
  value only once that capability actually exists (see the gVisor/Falco
  verification spike tracked in `to-do.md`).
- **`llm`** (`provider`, `model`) and **`budget_usage`**
  (`steps_used`/`tokens_used`/`wall_clock_seconds_used`/`spend_usd_used`) —
  what actually ran and what it cost. No key material ever appears here or
  anywhere else in this contract — only the env-var *name* is referenced in
  the request, and only provider+model are echoed in the report.
- **`confidence_threshold_applied`** and **`gate_verdict`** — see §3.
- **`inconclusive_reason`** — required whenever `gate_verdict=inconclusive`
  (enforced in the schema); one of `sandbox_failure`, `telemetry_failure`,
  `timeout`, `budget_exhausted`, `internal_error`, `coverage_not_proven`, or
  `awaiting_human_review`. Every value maps to CLI exit code `2` — this
  holds even for `awaiting_human_review`: the scan exits immediately and
  does not wait for the review (§3a).
- **`confidence_review_lower_bound_applied`** — the lower confidence bound
  alongside `confidence_threshold_applied` (the upper bound); see §3a.
- **`human_review`** (on a `Finding`, optional) — present only once a human
  has recorded a decision for that specific finding. See §3a.
- **`llm.llm_routing_used`** (on `LlmRun`, optional) — audit record of which
  BYOK routing tier actually handled raw/hostile content for this scan
  (`guardrails/POLICY.md` §5.2–5.3), independent of what `LlmConfig` in the
  request merely requested. Its `acknowledged_at` is **required** (schema
  `allOf`) whenever `cloud_opt_in_scope=planning_and_raw_content`, and is
  the exact value the request's own `LlmConfig.raw_content_tradeoff_
  acknowledged_at` carried — itself required (schema `allOf`, same
  required-together pattern) whenever `LlmConfig.raw_content_tradeoff_
  acknowledged=true`. Neither this API nor the orchestrator ever
  synthesizes this timestamp from request-receipt or report-build time;
  `guardrails.llm_routing.route_content` refuses to invent one. See
  `cli.py`'s own `build_scan_request`/disclosure-banner code for where the
  real acknowledgment moment is actually produced for a config-file-driven
  opt-in that doesn't already carry its own timestamp.

## 3. Gate-verdict derivation

`gate_verdict` is computed in this precedence order — **block, then
inconclusive, then pass**:

1. **`block`** iff at least one finding has `verdict=confirmed_exploitable`.
   No confidence check happens here — see "Where confidence actually
   applies" below for why that's correct, not an oversight.
2. Else **`inconclusive`** iff the run failed/errored
   (`inconclusive_reason` set), any finding has `verdict=inconclusive`, or
   **any finding has `review_status=reviewable`** (a finding already held
   as `inconclusive` pending human review, or a sub-threshold confirmed
   finding that already blocked under rule 1 — either way, `pass` is never
   reachable for a reviewable finding; see §3a).
3. Else **`pass`**.

Rule 2's `review_status` clause is what correctly keeps `pass` out of reach
for a sub-threshold-but-not-too-low finding (confirmed or clean) and for a
dynamic agent's clean result awaiting its mandatory review — without this
derivation needing to compare `Finding.confidence` against
`confidence_threshold_applied`/`confidence_review_lower_bound_applied`
itself (that comparison is the *Verifier's* job, at finding-construction
time, per the invariants documented on `Finding.confidence` and §3a below).

### Where confidence actually applies

`confidence_threshold_applied` gates the **Verifier's** decision at
*finding-construction* time, not a second check at gate-derivation time:
when telemetry evidence exists for an attempt, the Verifier assigns
`verdict=confirmed_exploitable` only if its confidence in that evidence is
`>= confidence_threshold_applied`; below that bar, it must assign
`verdict=inconclusive` instead (ambiguous signal, routed to HITL review —
see `guardrails/POLICY.md`), never `confirmed_exploitable` with a low
score and never a silent `not_exploitable`. By the time a finding reaches
`gate_verdict` derivation with `verdict=confirmed_exploitable`, confidence
has already cleared the bar — re-checking it at rule 1 would just be a
second, redundant gate on the same fact. This also closes a fail-open path
an earlier draft of this contract had (a confirmed, telemetry-backed
exploit could ship if its confidence landed under the threshold) — the
project's own acceptance rule is "never pass a provably-exploitable build,
zero false-negatives," and this derivation now matches that exactly: once
exploitability is confirmed, it always blocks, regardless of confidence.
See `api/evidence_report.schema.json`'s `confidence_threshold_applied` and
`Finding.confidence` descriptions for the normative statement of this
invariant — it is not mechanically enforceable in JSON Schema (it spans
two different objects in the document), so the Verifier implementation
(Phase 2/3) must uphold it at construction time; add a unit test for it
specifically rather than relying on schema validation to catch a
violation.

A requested class with no matching finding is *not* a fourth path into
`inconclusive` — it makes the report itself invalid (the per-class coverage
rule in `evidence_report.schema.json` is a schema-validity constraint, not
a `gate_verdict` input). A consumer that receives such a report has received
a malformed evidence report, which §4 already covers: the CLI exits `2`;
CI treats it as block.

Rules 1 and 3 are mutually exclusive with rule 2 by construction — the
schema's `allOf` enforces that `gate_verdict=pass` cannot coexist with
`inconclusive_reason` set or any `verdict=inconclusive` finding, so this
precedence is a structural property of a valid report, not just a
derivation rule each consumer has to re-implement correctly.

`confidence_threshold_applied` is the request's optional
`confidence_threshold` (default `0.7`, provisional pending the guardrail
policy at `guardrails/`) or the guardrail-policy default when the request
omits it. It is always recorded in the report, so `gate_verdict` can be
reproduced from the report alone without re-fetching the original request.

**Resolved (was an owner-confirm flag in the first draft of this
contract):** the first draft had `confidence_threshold_applied` re-checked
at gate-derivation time, which let a confirmed, telemetry-backed exploit
ship if its confidence landed under the bar — a fail-open path that
contradicted the project's own acceptance rule ("never pass a
provably-exploitable build, zero false-negatives"). Fixed by moving the
threshold check to Verifier finding-construction time instead (see "Where
confidence actually applies" above): a `confirmed_exploitable` finding now
always blocks, full stop, with no confidence escape hatch at this layer.

## 3a. Human-in-the-loop (reviewable findings)

Full rule: `guardrails/POLICY.md` §6 (the R1–R9 outcome table is the single
authoritative statement of this branching; this section is a pointer into
it, not a restatement, so the two cannot drift apart silently).

- **Two confidence bounds, not one.** `confidence_threshold_applied` (upper)
  and `confidence_review_lower_bound_applied` (lower) together split a
  finding's confidence into three bands: at/above the upper bound (trusted,
  not reviewable), between the bounds (reviewable), below the lower bound
  (too little signal to review — resolves automatically, same as "trusted",
  just for the opposite reason).
- **Reviewable is orthogonal to automatic outcome.** A reviewable finding
  already has its `block`/`inconclusive` outcome applied immediately — the
  scan never waits on a human (§4 below still applies in full). A
  `confirmed_exploitable` finding in the reviewable band is `block` *now*;
  review can only affirm it or (if coverage allows) walk it back.
- **A `not_exploitable` finding without `coverage_ref` is never reviewable**
  — it is `inconclusive`/`coverage_not_proven` and terminal. A human cannot
  manufacture coverage that was never collected; only a real re-run fixes
  this.
- **A dynamic agent's clean result is always reviewable**, even at full
  confidence with proven coverage — `guardrails/POLICY.md` §6.4.
- **`Finding.human_review`**, once recorded, is terminal for that finding:
  a **re-check** re-derives `gate_verdict` from the stored report with the
  decision substituted in (full §2.5 aggregation + §6.1 table, not a
  shortcut), keyed by `(commit_sha|image_digest, finding_id)` — never by
  `scan_id`, which `POST /scans` mints fresh every call.

**Resolved 2026-10-31 (owner picked a default — see `to-do.md`):** the
dashboard is promoted from pure reporting-only to the **durable system of
record** for this one additional purpose. It already needs a persistent
store (Postgres) to list scan history, so it reuses that store rather than
standing up a second durable service. Concretely:
- The dashboard exposes one narrowly-scoped **write** endpoint —
  `POST /reviews` — accepting exactly §6.3's shape (`commit_sha|
  image_digest`, `finding_id`, `decision`, `reviewer_identity`, `reason`).
  This is the *only* write surface it has; it still does no configuration
  (target selection, budgets, LLM routing remain entirely CI-workflow-file
  driven, per the original decision).
- Every evidence report POSTed to the dashboard is retained durably, keyed
  by `(commit_sha|image_digest)`, specifically so a later recheck has
  something to re-derive `gate_verdict` from (§3a, `guardrails/POLICY.md`
  §6.2.3).
- Consequence for §4's "failed POST never changes the exit code" rule:
  that rule is unchanged for the *scan's own* gate decision (still final
  the moment the scan ends) — but a failed POST now means a reviewable
  finding has no durable copy to review later, so the orchestrator SHOULD
  retry the dashboard POST with backoff before giving up, specifically for
  reports containing a `review_status=reviewable` finding. This is a
  best-effort strengthening, not a new blocking requirement on the CLI exit
  code.
- A "recheck" is a `GET` against the dashboard's stored report plus
  recorded reviews, re-running §2.5's aggregation and §3a's table against
  that stored state — not a new `POST /scans` call.
- **A recheck's output is its own, smaller shape — never a new
  `evidence_report.schema.json` document.** The *original* stored report
  for a scan keeps its original `gate_verdict` forever (that was the
  true, correct automatic outcome at scan time, before any review
  existed) — a recheck does not mutate it and does not need to construct
  a new Finding/Report that re-validates against this schema's
  `review_status`/`gate_verdict` rules (which describe the *original*
  report's invariants, not a post-review recheck's). Concretely, a
  recheck's result is something like `{original_gate_verdict,
  effective_gate_verdict, resolved_via: [human_review ids]}`, computed by
  `guardrails.outcome`'s pure functions directly from the stored report
  plus recorded `human_reviews` rows. This is what keeps a dismissed
  dynamic-agent clean result (R5 → PASS, see `guardrails/POLICY.md`
  §6.1 step 4) representable at all — forcing it back through this
  schema's `review_status`-implies-non-pass rule would make it
  unexpressable, which is a sign the recheck output needs its own shape,
  not a sign this schema needs loosening.

## 4. CLI exit-code contract

The exit code is a direct mapping from `gate_verdict` (see §3 for exactly
when each value applies — do not re-derive it from individual fields, use
`gate_verdict` itself):

| Exit code | `gate_verdict` | CI behavior |
|---|---|---|
| `0` | `pass` | Build may proceed. |
| `1` | `block` | Fail the build. |
| `2` | `inconclusive` | **Fail the build — treat exactly like `1`.** |

**The only exit code that may pass a build is `0`.** Everything else blocks:
not just `1` and `2`, but any abnormal termination the CLI's own exit code
can't even express cleanly — an OOM kill (`137`), a CLI crash, a Docker
image that fails to start, a backend that's unreachable, or an evidence
report that fails to validate against `evidence_report.schema.json`. A CI
wrapper (`action.yml`, or the Jenkins/ArgoCD equivalents) MUST be written
fail-closed: treat "did this process exit `0`" as the pass condition, never
"did this process avoid exiting `1`".

This is why exit `2` exists as a distinct code at all, rather than folding
into `1`: it lets operators see *why* a build was blocked (confirmed exploit
vs. "the gate itself couldn't finish") without changing what CI does about
it — which is always the same thing, fail the build.

**Dashboard delivery failures never change the exit code.** If
`dashboard_report_url` was set and the POST to the dashboard fails (network
error, dashboard down, non-2xx), that failure is logged but does not alter
`gate_verdict` or the exit code — the gate decision is already final by the
time that POST is attempted, and the dashboard is reporting-only. (The
alternative, treating dashboard delivery as part of the gate, would couple
CI pass/fail to a service that has no business making that decision, so
this holds regardless.)

**This assumption has a known gap for *reviewable* findings specifically
(§3a) — not yet owner-resolved.** If a reviewable finding's report fails to
reach durable storage (today, that would mean this dashboard POST, since
the per-scan backend is ephemeral), there may be nothing left for a human
to review against later. This does not change the exit code rule above —
the scan's own gate decision stays final either way — but it does mean a
lost POST can silently foreclose a review opportunity the policy intended
to offer. See §3a's open architecture question.

## 5. Dashboard POST contract

Defined in `api/dashboard_post.schema.json`, not in `api/openapi.yaml` —
the dashboard is the *server* for this call, not this backend, so its
contract doesn't belong in this backend's OpenAPI document.

Shape: `{ "routing": { "repository", "pipeline_run_id", "commit_sha"? },
"report": <full evidence report> }`. The dashboard does no configuration,
so `routing` carries only enough to group scans by repo/pipeline-run — it
is not a settings payload. `report` is always the complete evidence report
(same shape as `GET /scans/{scan_id}/evidence`), never a summary, since the
dashboard has no separate endpoint to fetch the rest.

## 6. Deliberately out of scope (flagged, not built)

Per the Phase 0 brief: keep this lean to what the four vuln classes and the
pipeline actually require, and flag anything more as a note rather than
building it.

- **Authentication/authorization for calling this API** (API keys,
  sessions, OAuth). This API is invoked by the SentinelGate CLI/Docker
  image, normally against `localhost` for one scan's lifetime, not exposed
  as a shared multi-tenant service in this version. Would need revisiting
  if this backend is ever run as a standing shared service rather than
  spun up per-scan.
- **Rate limiting** (`429`, `X-RateLimit-*` headers).
- **`Idempotency-Key`** on `POST /scans`.
- **A `GET /scans` list/history endpoint** — history lives in the
  dashboard's own store, populated by the POST contract in §5.
- **HATEOAS** beyond the single `evidence_url` convenience link on
  `ScanStatus`.

None of these are structurally hard to add later (the schema's
`additionalProperties: false` objects and the versioned
`evidence_report.schema.json` `schema_version` field are meant to make
additive changes safe); they're omitted now because nothing in the four
vuln classes or the CI-gate pipeline requires them yet.

## 7. Implementation notes for consumers

Three things every component that validates against these files (verifier,
CLI, dashboard) needs to get right, or the invariants in §2–§4 are not
actually enforced at runtime no matter how carefully they're written here:

- **Enable format assertion explicitly.** Under JSON Schema 2020-12 (which
  both `.schema.json` files declare), `format` (`date-time`, `uuid`,
  `uri-reference`, …) is annotation-only by default — a validator that
  doesn't opt in to format assertion will silently accept
  `"started_at": "yesterday"`. In Python's `jsonschema`, pass
  `format_checker=Draft202012Validator.FORMAT_CHECKER` explicitly (and
  install the `jsonschema[format]` extra); confirm the equivalent setting
  in whatever validates this in the orchestrator/verifier.
- **Don't trust generated models alone.** Codegen (e.g. Pydantic models via
  `datamodel-code-generator`) will reproduce `properties`/`required`/`enum`
  but typically drops `if`/`then`/`allOf` conditionals — which is exactly
  where the coverage, telemetry-required-for-confirmed, and
  pass/block/inconclusive-dominance invariants live. Any component that
  only validates against a generated model, not the JSON Schema file
  itself, at its serialization boundary is silently losing those
  invariants.
- **FastAPI's default validation-error body does not match this
  contract.** FastAPI's built-in `RequestValidationError` handler returns
  `{"detail": [...]}`, not the `Error` shape (`code`/`message`/`details`)
  this spec defines for `422` responses. The backend must override that
  exception handler to emit the contract's shape.
