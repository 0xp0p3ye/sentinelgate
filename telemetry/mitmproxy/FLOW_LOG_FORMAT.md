# SentinelGate mitmproxy flow-log format

**Status:** Phase 1 build artifact, produced by `telemetry/mitmproxy/addons/sentinelgate_policy.py`.
**Audience:** the Verifier component (built later, not by this component) and anything else that
needs to read `/flows` after a scan. This document is the contract that component depends on --
treat a change here as a breaking change to that contract, not a free-form log format.

This mitmproxy container is the **sole** network path between the orchestrator's agents and the
sandboxed `juice-shop`/`dvwa` targets (see `docker-compose.yml`'s own comment on the `mitmproxy`
service, and `sandbox/README.md` Sec1). Every request/response pair that crosses that boundary is
written here, whether it was forwarded or blocked by policy -- a blocked request is still a flow
record, not a silent gap, since the policy decision itself (and, for DVWA, whether the security
cookie had to be forcibly pinned) is part of the evidence a later Verifier/HITL reviewer needs.

Everything in `/flows` is written by the single mitmweb process running as the image's
unprivileged `mitmproxy` user (uid 1000) -- see the Dockerfile for why.

## Why this is not mitmweb's own flow API

docker-compose.yml publishes `127.0.0.1:8081` and its own comment calls it "mitmproxy web UI /
flow API, for the Verifier's telemetry reads." That API exists (mitmweb always runs one) and can
be used for interactive/ad-hoc debugging, but it is **not** the contract this document describes,
for three concrete reasons: (1) mitmweb keeps its flow store in memory only -- it is lost on
container restart, and every sandbox target in this project restarts (`restart: "no"`,
deliberately, per `sandbox/ISOLATION.md` Sec5) between most chaos/evaluation runs; (2) it is an
unbounded in-memory structure against this container's `mem_limit: 256m` (`docker-compose.yml`) --
a long scan with many flows is a real OOM risk against that cap, which the JSONL-to-disk approach
below does not share; (3) while no `web_password` is configured in this image, mitmweb still gates
the web UI/API behind a random per-run token embedded in its own startup-log URL (confirmed by
actually running the built image: `Web server listening at http://0.0.0.0:8081/?token=<hex>`) --
reachable only because its published port is loopback-only, and only to whoever can already read
this container's logs to get that token. Fine for a human debugging locally, not something a
second automated component should be built to depend on (it would need a way to fetch that token
from the container's logs first, which this document does not specify). The JSONL files under
`/flows` are the stable, durable, documented contract. The web API on 8081 is a convenience/debug
surface only.

## Layout

```
/flows/
  <scan_id>.jsonl        one file per scan, newline-delimited JSON, one line per HTTP flow
  _unscoped.jsonl        fallback bucket -- see "Scan-id handling" below
  bodies/
    <flow_id>-req.bin    raw request body for that flow, capped (see below)
    <flow_id>-resp.bin   raw response body for that flow, capped (see below)
```

A "flow" here is one mitmproxy `HTTPFlow`: one HTTP request and (if the request was forwarded,
not blocked) its one response. `flow_id` is mitmproxy's own `flow.id` (a UUID). Files under
`bodies/` are only written when the corresponding body is non-empty.

## How a scan is identified: `X-SentinelGate-Scan-Id`

The orchestrator sets this request header on every proxied request for a given scan. The addon
reads it, validates it against `^[A-Za-z0-9_-]{1,128}$` (this header rides on a request made by
the agent's own HTTP client, so -- even though it's documented as orchestrator-set -- it is never
trusted as a safe filesystem-path component without that check), and uses the validated value as
the JSONL filename (`<scan_id>.jsonl`). A missing header, or a value that fails that pattern, goes
to `_unscoped.jsonl` instead, with the raw (unsanitized) value still recorded in the record's own
`scan_id_raw` field for debugging -- the record is never silently dropped, only mis-bucketed to a
safe, fixed filename.

**This header, and the three below, are stripped from the request before it is forwarded** to
`juice-shop`/`dvwa` -- they are orchestrator/proxy-internal metadata, never something the
sandboxed target app should see or be able to reflect back into its own response.

## Other control headers

| Header | Set by | Meaning |
|---|---|---|
| `X-SentinelGate-Scan-Id` | orchestrator | see above; determines the output filename |
| `X-SentinelGate-Vuln-Class` | orchestrator/agent | one of `sqli`\|`xss`\|`rce`\|`upload_traversal` (the exact `VulnClass` enum in `api/evidence_report.schema.json`) -- which vuln class this specific request is in service of. Recorded verbatim in the flow record's `vuln_class` field after validating it against `^[A-Za-z0-9_-]{1,64}$` (invalid values are dropped to `null`, never used to corrupt the filename or a downstream query -- this header never touches a filesystem path the way scan-id does, so the validation here is about query-ability, not path safety). This is what lets a Verifier filter one scan's JSONL file down to "every flow belonging to the sqli coverage check" without re-deriving that mapping from request content. |
| `X-SentinelGate-Payload-Id` | orchestrator/agent | an identifier for one specific payload attempt within a vuln class (e.g. a baseline-payload-set index). Recorded verbatim (not validated against a pattern -- it never touches a filesystem path). This is the field a Verifier's **coverage proof** (`guardrails/POLICY.md` Sec0/Sec2.5: "independent proof that the class's baseline payload set was actually sent") is expected to key on: for a given `vuln_class`, the set of distinct `payload_id` values actually observed in the JSONL file is the evidence that the whole baseline payload set was sent, not just claimed by the agent. |
| `X-SentinelGate-Agent-Id` | orchestrator | which agent (static specialist or dynamic new-CVE agent) issued this request. Recorded verbatim. |
| `X-SentinelGate-Bootstrap-Token` | operator (manual, one-time) | only meaningful for DVWA's `setup.php` -- see "DVWA-specific fields" below. Never set by routine agent/orchestrator traffic. |

## `coverage_ref` convention

`api/evidence_report.schema.json`'s `Finding.coverage_ref` is documented as a `uri-reference`
"Pointer to the mitmproxy coverage-log slice proving this vuln class's baseline payload set was
actually sent." The convention this component produces (built by `policy_core.coverage_ref_for()`,
so the code and this doc cannot silently drift apart) is:

```
<scan_id>.jsonl?vuln_class=<vuln_class>
```

e.g. `a1b2c3d4-....jsonl?vuln_class=sqli`. This is a valid relative URI-reference (RFC 3986) whose
path component is the exact flow-log filename, relative to this volume's root, and whose query
tells a consumer which lines to treat as that class's coverage evidence: every JSONL line in that
file whose `vuln_class` field equals the query value. A Verifier resolving this should: open
`<scan_id>.jsonl` under `$SENTINELGATE_FLOWS_ROOT` -- the host directory `docker-compose.yml`
bind-mounts at this container's `/flows` (see that file's own comment on the `mitmproxy` service's
`volumes:` entry, and README.md's "Running the full stack" section for the exact value a
host-native orchestrator process must export this as) -- filter lines by
`vuln_class`, and derive coverage from the distinct `payload_id` values present (and, for a
rejected/blocked flow, from `policy_decision.allowed=false` -- a payload the policy layer itself
blocked was never actually delivered to the target, which matters to whether it counts as "sent"
for coverage purposes; this component intentionally does not make that judgment call itself, it
only records the fact so the Verifier can).

## Flow record shape (one JSON object per line)

```jsonc
{
  "schema_version": "1.0.0",
  "record_type": "http_flow",
  "flow_id": "3f9c2e2a-...",             // mitmproxy's own flow.id
  "scan_id": "a1b2c3d4-...",             // null if this record is in _unscoped.jsonl
  "scan_id_raw": "a1b2c3d4-...",         // header value as received, even if it failed validation
  "vuln_class": "sqli",                  // null if the header was absent/invalid
  "payload_id": "sqli-baseline-07",      // null if the header was absent
  "agent_id": "sqli-static-agent",       // null if the header was absent
  "method": "GET",
  "url": "http://juice-shop:3000/rest/products/search?q=...",
  "target_id": "juice-shop",             // null only if the request was rejected before any
                                          // allowlist entry's hostname even matched
  "timestamp_start": 1769900000.123,     // UTC epoch seconds, request() hook time
  "timestamp_end": 1769900000.456,       // UTC epoch seconds, response()/error() hook time
  "status_code": 200,                    // null for a flow that errored before a response existed
  "request_headers": { "...": "..." },   // forwarded request headers (control headers already
                                          // stripped); NOT redacted -- see "No redaction" below
  "response_headers": { "...": "..." },  // null if no response was ever received
  "request_body_ref": "bodies/3f9c2e2a-...-req.bin",   // relative path under this volume; null if empty
  "response_body_ref": "bodies/3f9c2e2a-...-resp.bin", // relative path under this volume; null if empty
  "request_body_truncated": false,
  "response_body_truncated": false,
  "policy_decision": {
    "allowed": true,
    "reason": "target_id='juice-shop': all resolved address(es) ('172.20.0.5',) are private/..."
  },
  "dvwa_cookie_pinned": false,           // true iff the DVWA security cookie had to be forcibly
                                          // overwritten for this request (see below)
  "dvwa_original_security_cookie": null, // the value that was overwritten, if any -- a tamper signal
  "blocked_dvwa_state_change": false,    // true iff this request was blocked for targeting
                                          // security.php/setup.php on the dvwa target
  "error": null                          // mitmproxy's own flow.error, if the flow errored
                                          // (e.g. upstream connection refused) rather than
                                          // producing a response
}
```

**A consumer MUST treat a non-null `error` together with a null `status_code` as "never delivered",
overriding `policy_decision.allowed` if the two disagree.** `policy_decision` reflects the
allow/deny decision made in mitmproxy's `request()` hook (the PRIMARY enforcement point, and the
one that produces the clean 403 body for a normal deny). A second, independent backstop check runs
in the `server_connect()` hook immediately before the real upstream TCP connection opens
(NARROWING, not fully closing, the time gap between `request()`'s check and the real connection --
confirmed live during this build that mitmproxy still performs its own DNS resolution after this
hook returns, so a true closure would need more than this hook alone; see
`addons/sentinelgate_policy.py`'s module docstring for why the remaining gap is accepted rather
than fixed further -- Docker's embedded per-network DNS for `juice-shop`/`dvwa`-style service
names is not something an attacker reachable only through the sandboxed app can rebind); if that backstop ever disagrees with
`request()`'s own earlier check (expected only in a genuine DNS-rebinding window between the two),
it kills the connection via mitmproxy's own `data.server.error`, and the flow reaches this
component's `error()` hook, never `response()`. Because `ServerConnectionHookData` (the
`server_connect()` hook's argument) carries no direct reference back to the `HTTPFlow` that
triggered it, `policy_decision` in that specific case still reflects `request()`'s now-superseded
`allowed: true` -- it is **not** corrected in place. `error` (non-null) and `status_code` (null)
together are therefore the authoritative "was this actually delivered" signal for that one edge
case, not `policy_decision.allowed` alone. In every other case (the overwhelming majority -- a
normal allow, a normal `request()`-stage deny, or a CONNECT denial) `policy_decision` and
`error`/`status_code` already agree, so this distinction only matters for that one backstop path.

`raw_data_ref`-style pointers (`request_body_ref`/`response_body_ref`) deliberately never inline
body content into the JSONL line itself -- this mirrors `api/evidence_report.schema.json`'s own
`TelemetryEvidence.raw_data_ref` convention (a pointer to the raw artifact, never the raw data
inlined) on purpose, not by coincidence, so a consumer already familiar with that report's shape
sees the same pattern here.

## Body capture and truncation

Request/response bodies are written to `bodies/<flow_id>-req.bin` / `bodies/<flow_id>-resp.bin`,
capped at `SENTINELGATE_FLOW_BODY_MAX_BYTES` (default **65536** bytes / 64 KiB) each. A body over
that cap is truncated to the first N bytes and the corresponding `*_body_truncated` field is set
`true` -- a consumer MUST check that flag before treating a body file as complete. This cap exists
to bound disk usage per flow; it is independent of, and unrelated to, `guardrails/config.schema.
json`'s `prompt_injection_defense.max_observation_chars` (8000 chars), which bounds what an LLM
agent ever sees in its own context, not what this component persists to disk for later audit.

## No redaction

Headers and bodies are persisted as-is, with no redaction of any kind. This is acceptable only
because every flow here is strictly internal to this project's own disposable sandbox targets
(`juice-shop`/`dvwa`, neither of which this project ever seeds with real credentials or production
data -- see `guardrails/POLICY.md` Sec3.2's "No production credentials... are ever injected into
agent context or sandbox config"). This would NOT be an acceptable default if this proxy were ever
pointed at anything else.

## DVWA-specific fields

Per `sandbox/dvwa/docker-compose.fragment.yml`'s own `DEFAULT_SECURITY_LEVEL`/`DVWA_SECURITY_LEVEL`
comment and `sandbox/README.md` Sec4: DVWA's `dvwaSecurityLevelGet()` trusts a `security` request
cookie unconditionally, with no CSRF check on that read path, overriding the `DVWA_SECURITY_LEVEL`
env var for every request that carries one. This addon forcibly overwrites (never merely sets if
absent) the `security` cookie on every request to the `dvwa` target to the value of
`SENTINELGATE_DVWA_SECURITY_LEVEL` (falling back to `DVWA_SECURITY_LEVEL`, then `"low"`) -- see
`policy_core.pin_dvwa_security_cookie()`.

- `dvwa_cookie_pinned`: `true` whenever the forced value differed from whatever the incoming
  request already carried (including "carried none at all" only counts as a change if the pinned
  value differs from DVWA's own env-var default, but this component does not special-case that --
  it is `true` whenever `pin_dvwa_security_cookie()`'s output differs byte-for-byte from the
  original `Cookie` header).
- `dvwa_original_security_cookie`: the `security` cookie's original value (if any) before the
  overwrite -- a tamper signal, not just a debugging aid: an agent (or injected content) attempting
  to flip the security level is itself evidence worth keeping, per `sandbox/README.md` Sec4's own
  framing of a level change as "a signal worth capturing." The pin strips, and this field reports,
  both a plain `security=...` crumb AND PHP's bracket-array form (`security[x]=...`, any inner
  key) -- empirically confirmed during this build that PHP's `$_COOKIE['security']` becomes an
  ARRAY from the bracket form and that array wins over a plain scalar crumb regardless of which
  one the client sent first, so stripping only the exact string `security` would have silently
  let a `security[x]=...` crumb defeat the pin entirely. When the original crumb used bracket
  syntax, this field holds the literal crumb (e.g. `"security[x]=anything"`), not a bare value,
  so the tamper attempt's exact shape is visible in the log, not collapsed away.
- `blocked_dvwa_state_change`: `true` for a request this addon blocked outright because it targeted
  `security.php` or `setup.php` on the `dvwa` target (path-segment matched after percent-decoding
  and `posixpath.normpath`, so `/dvwa/security.php`, `/security.php/x`, and a percent-encoded path
  all match). **Chosen behavior: block AND log**, not merely log-and-allow -- the brief explicitly
  left this as an implementer's choice; blocking was chosen because the cookie pin above is only
  load-bearing for the evaluation's low-vs-impossible pairs if the level genuinely cannot be
  changed out from under it mid-scan by any path, including the real UI form. `security.php` gets
  **no bypass at all**, ever -- nothing in this project's design has a legitimate automated reason
  to reach it. `setup.php` gets a narrow, explicit, operator-only bypass: send
  `X-SentinelGate-Bootstrap-Token` matching the proxy's own `SENTINELGATE_BOOTSTRAP_TOKEN` env var
  (unset by default, meaning **no bypass exists at all** unless an operator deliberately
  configures one) for the one-time DB initialization `sandbox/README.md` Sec3 documents as
  required before DVWA will serve anything (`setup.php` "Create / Reset Database", a real
  `GET`-for-CSRF-token-then-`POST` sequence, not a single blind POST -- this addon does not
  automate that sequence itself, it only lets a caller who already knows the shared token through
  to perform it). Routine agent/orchestrator scan traffic has no reason to ever send this header
  and should never be configured with the token.

## Versioning

`schema_version` (currently `"1.0.0"`) identifies this record shape, independent of
`api/evidence_report.schema.json`'s own `schema_version` (also currently `"1.0.0"` -- a
coincidence of both starting at the same value, not a claim that the two version numbers are
coupled or must move together). A consumer should check this field and branch on, or reject,
versions it doesn't understand, the same way `docs/api-contract.md` Sec7 asks of the evidence
report itself.

## What has been verified live, and what still needs the real stack

This format, and the addon that writes it, were built and unit-tested against
`telemetry/mitmproxy/addons/policy_core.py`'s pure functions directly (51 tests, see
`telemetry/mitmproxy/tests/test_policy_addon.py`) and additionally exercised against several
standalone (non-`docker compose up`) container runs of the actual built image during this build --
not just unit-tested in isolation:
- A deny-only smoke test (single default-bridge network) proved real 403s against this machine's
  actual `host.docker.internal:11434` (a real, running Ollama server) and a real public host, and
  that a CONNECT is actually killed, not tunneled.
- A two-internal-network smoke test (one network with a `traefik/whoami` container aliased `dvwa`,
  a second with one aliased `juice-shop` on port 3000, the proxy joined to both plus the default
  bridge) proved the full ALLOW path for the first time: both targets return 200 through the
  proxy; the DVWA cookie pin applies and is logged correctly (including with a split `Cookie:`
  header sent as two separate header lines, and with `DVWA_SECURITY_LEVEL=impossible` set only via
  that env var, confirming the fallback chain works); `security.php`/`setup.php` are blocked by
  default; the `setup.php` bootstrap-token bypass works with the correct token, is rejected with
  the wrong one, and never applies to `security.php` even with a correct token; the bootstrap
  token itself never appears anywhere under `/flows`; and -- the strongest available proof of
  **required test 3** short of the live stack -- adding a third allowlist entry whose `base_url`
  is `http://host.docker.internal:11434` (so the hostname genuinely matches an allowlist entry)
  still produced a 403 against the real Ollama server, with the logged reason explicitly citing
  the forbidden resolved IP despite the hostname match.
- The startup log's forbidden-networks list, checked against this same two-internal-network setup,
  listed only the default bridge subnet -- neither `--internal` network ever appeared, matching
  the intended `core`-only-is-egress-capable design in `policy_core.discover_default_gateway_ips()`
  / `discover_default_route_subnets()`.

**Still not verified, and genuinely needs the real stack:** the real `setup.php` CSRF
GET-token-then-POST sequence against a real DVWA container (confirmed the bootstrap-token bypass
lets a request through in isolation, but not yet that a real DVWA setup flow succeeds once it
does); and mitmweb's in-memory flow-store memory usage against this container's `256m` `mem_limit`
under a realistically long scan's flow volume.

**Confirmed live against the real stack** (docker-expert, 2026-10-31, `docker compose up -d
qdrant mitmproxy juice-shop dvwa` against this project's actual `docker-compose.yml` -- the three
items the paragraph above used to list as still needing the real stack, now resolved):
- The real three-network Compose topology (`sentinelgate-core` + `sentinelgate-sandbox-juice` +
  `sentinelgate-sandbox-dvwa`, exactly as this project's own `docker-compose.yml` wires the
  `mitmproxy` service). The startup log's forbidden-networks list contained exactly
  `sentinelgate-core`'s own subnet and nothing else -- neither sandbox network appeared, matching
  the intended design.
- Real `juice-shop`/`dvwa` application responses, not a `whoami` stand-in: a proxied
  `GET http://juice-shop:3000/rest/admin/application-version` returned the real
  `{"version":"20.3.0"}` body with a real 200, and a proxied `GET http://dvwa/login.php` returned
  a real DVWA login page with a real 200, both through `127.0.0.1:8080`. The DVWA cookie pin
  applied for real against the real app (`dvwa_cookie_pinned: true`, forwarded `Cookie:
  security=low` on a request that carried no cookie at all). A deny case
  (`GET http://example.com/`, not in the allowlist) returned a real 403
  `sentinelgate_policy_denied` body and was logged with `policy_decision.allowed: false`,
  `target_id: null`.
- `/flows` as a genuine host bind mount (`docker-compose.yml`'s own comment on the `mitmproxy`
  service's `volumes:` entry): `docker inspect sentinelgate-mitmproxy` showed
  `{"Type": "bind", "Source": "<repo>/.sentinelgate/flows", "Destination": "/flows"}`; all three
  requests above produced real JSONL lines at that exact host path (not just inside the
  container), readable directly by `verifier.flow_log.load_flow_log` and by
  `orchestrator.graph._load_flow_records` (which reported `telemetry_reachable=True` with 3 real
  records for the scan_id used) from a plain host Python process with no Docker SDK/exec
  involved -- the actual consumer path a host-native orchestrator uses, not just a raw file
  listing.
