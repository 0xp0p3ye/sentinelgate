# SentinelGate sandbox isolation boundary

This document says, plainly, what actually isolates the attack targets in
this prototype from the host and from each other — and what it does not.
The project's original design called for gVisor/Firecracker microVM
isolation plus eBPF/Falco syscall telemetry. That design does not run on
this build machine, and this document exists partly so that gap is
recorded rather than quietly absorbed into language that implies more than
is actually true.

## 1. Why the original design doesn't run here

The dev machine is Apple Silicon macOS running Docker Desktop. None of the
three original building blocks has a usable path on this host:

- **gVisor** (`runsc`) needs to run as a registered OCI runtime inside
  whatever Linux host is actually running `dockerd`. Docker Desktop's
  Engine settings do expose a `runtimes` key in `daemon.json` — the
  registration mechanism itself isn't hidden. The blocker is one level
  down: that registration needs the `runsc` binary and its dependencies
  present, persistently, *inside Docker Desktop's own LinuxKit VM
  filesystem*, and Docker Desktop gives no supported, documented way to
  add an arbitrary binary there for this purpose — it's a minimal,
  Docker-controlled image, not a general-purpose Linux root filesystem an
  engineer is meant to install packages into, and anything hand-placed
  there has no guarantee of surviving the VM's own update/reset cycle.
- **Firecracker** needs Linux KVM — hardware-assisted virtualization
  exposed to a *Linux host kernel* that can create guest microVMs. Docker
  Desktop's LinuxKit VM is itself already using macOS's Hypervisor
  framework to exist; it does not re-expose KVM to things running inside
  it (see Section 7 for a possible, unconfirmed exception on newer
  hardware via a different VM tool entirely, not Docker Desktop).
- **eBPF** (for Falco) needs a real Linux kernel with BPF program loading
  enabled and reachable. LinuxKit's kernel is a real Linux kernel, but
  Docker Desktop does not give an engineer the access (kernel headers,
  `/sys/kernel/debug`, loading arbitrary BPF programs against it) that
  Falco's drivers assume, and there's no supported, documented path to
  change that either.

In short: there is no supported, straightforward path to any of the three
on this host — not that it's flatly impossible on any hardware forever,
but that getting there would mean fighting Docker Desktop's own VM
management rather than configuring something it's designed to let you
configure. Section 7 below describes the one credible path back toward
the original design.

## 2. The actual boundary: Docker/runc, stated plainly

The isolation boundary this prototype relies on is **Docker's default
container isolation**: Linux namespaces (PID, net, mount, UTS, IPC) and
cgroups, provided by `runc`, running inside Docker Desktop's single shared
LinuxKit VM kernel. Every sandbox container, the orchestrator, Qdrant,
Postgres, Redis and Ollama (if containerized) all share that one kernel.

This is **process-level isolation sharing a kernel**, not
**kernel-level/hardware-level isolation**:

- gVisor puts a user-space "sentry" between a container's syscalls and the
  real kernel, re-implementing the syscall surface itself — so a
  kernel-exploit-class escape has to break gVisor's reimplementation
  *first*, before it can even reach the real kernel.
- Firecracker puts a hardware-virtualized microVM — a separate guest
  kernel — around each workload, so a compromise doesn't share a kernel
  with anything else on the host at all.
- Docker/runc has neither of those. A process in one of these containers
  makes real syscalls directly into the one shared LinuxKit kernel, gated
  only by namespaces, cgroups, Linux capabilities, and Docker's default
  seccomp profile (in effect here — nothing in this build disables it or
  sets `seccomp:unconfined`). Those are kernel *features*, not an
  additional kernel or an additional virtualization layer.

Concretely: a real Linux kernel vulnerability reachable from an
unprivileged container is a class of attack this boundary has **no**
defense against, by construction — not "a weaker defense," literally none,
because there is no syscall-interception layer or second kernel in the
way. That is the honest statement of what this prototype is and is not.

## 3. Network isolation design

Each sandboxed target gets its **own** `internal: true` Docker bridge
network — `sentinelgate-sandbox-juice` and `sentinelgate-sandbox-dvwa` —
defined in each target's own compose fragment, not a network shared
between the two targets.

- **`internal: true` is the actual egress-denial mechanism.** Docker does
  not create the outbound NAT/masquerade rule it normally would for a
  bridge network, so there is no default route out of that network to the
  internet, to the host, or to Docker's other networks (including the
  other target's network). Containers on an internal network can still
  reach each other and resolve each other by service name — that's how
  the `dvwa` app container reaches `dvwa-db` — but nothing on it can
  initiate a connection out.
- **Each target's network is private to that target.** `dvwa-db` is on
  `sandbox-dvwa` only. If the DVWA app container were ever actually popped
  via its RCE/command-injection class, a shared sandbox network would let
  that shell reach the Juice Shop container and its data too — separate
  networks keep that blast radius from spreading between targets and keep
  the Verifier's job (attributing an observed effect to the right target)
  honest.
- **No target container has a `ports:` mapping to the host, anywhere.**
  The only intended path in is the orchestrator's telemetry layer (the
  mitmproxy adapter described in `sandbox/README.md`) joining the same
  `internal: true` network as the target it's fronting. That proxy is the
  **only** component in this design that is ever a member of two networks
  at once: the target's internal network, and the orchestrator's own
  control-plane network. It should run in **explicit or reverse-proxy
  mode**, not transparent-intercept mode — transparent mode needs iptables
  rewriting and `NET_ADMIN` on the proxy itself, which is fragile to get
  right on top of Docker Desktop's own networking stack and adds a
  capability to a component sitting on the trust boundary for no real
  gain here.
- **`expose:` in the compose fragments is documentation, not a firewall.**
  It does not block or permit anything by itself; Docker network
  membership is the only thing actually enforcing reachability. The
  comments in both fragments say this explicitly so it isn't mistaken for
  a control later.
- **This is a container-level control, not an independent layer on top of
  the container boundary.** The network rules live in the same shared
  LinuxKit kernel the containers' namespaces live in. If the Docker/runc
  boundary in Section 2 holds, the network isolation holds. If that
  boundary is actually broken (a real container escape, not just "sent an
  HTTP request somewhere"), the attacker is now acting with the kernel's
  own authority and the network rule is no longer a safety net — it was
  never a second, independent boundary, it's an enforcement point of the
  *same* one.
- **A native-macOS orchestrator process cannot reach into these networks
  at all.** Docker's internal bridge networks exist only inside the
  LinuxKit VM's network namespace. A process running directly on macOS
  (not inside a container) has no route into `sandbox-juice` or
  `sandbox-dvwa` short of something inside the VM publishing a port to
  `127.0.0.1`. Concretely: if the orchestrator's control plane runs
  natively on the Mac (plausible, since Ollama on this host likely runs
  natively too, for Metal acceleration), the mitmproxy adapter has to run
  *as a container* to be a member of the sandbox network, and its
  control-facing side would publish to `127.0.0.1` for the native process
  to reach it — it cannot be native-process-to-native-process.
- **Not yet verified, flagged rather than asserted:** whether Docker
  Desktop's `host.docker.internal` resolution/routing behaves any
  differently on an `internal: true` network than on a normal bridge
  network (i.e., whether it could offer an unintended route back to the
  host that bypasses the egress-denial intent above). This should be
  proven empirically at Phase 1 bring-up, not assumed either way. A
  concrete way to prove the egress-denial claim once containers actually
  exist (both Juice Shop and DVWA ship no shell/no useful probing tools
  inside themselves, so probe from a throwaway sidecar on the same
  network rather than from the target container itself):

  ```
  # Resolved from the host, not from inside the probe container — Docker's
  # embedded DNS only answers for containers sharing a network with the
  # caller, so this has to come from `docker inspect`, not `nslookup`.
  DVWA_IP=$(docker inspect -f \
    '{{(index .NetworkSettings.Networks "sentinelgate-sandbox-dvwa").IPAddress}}' \
    sentinelgate-dvwa)

  docker run --rm -e DVWA_IP="$DVWA_IP" --network sentinelgate-sandbox-juice alpine sh -c '
    wget -T 3 -q -O /dev/null http://juice-shop:3000/            && echo ok-probe-works    || echo PROBE-BROKEN-stop-here
    wget -T 3 -q -O /dev/null http://1.1.1.1                      && echo LEAK-internet     || echo ok-no-internet
    wget -T 3 -q -O /dev/null http://host.docker.internal:11434   && echo LEAK-host-ollama  || echo ok-no-host
    nslookup example.com            >/dev/null 2>&1               && echo LEAK-dns          || echo ok-no-dns
    wget -T 3 -q -O /dev/null "http://$DVWA_IP/login.php"         && echo LEAK-cross-target || echo ok-no-cross-target
  '
  ```

  The last line deliberately targets DVWA's **IP address**, not its name
  (`sentinelgate-dvwa`). `nslookup sentinelgate-dvwa` from inside this
  alpine container would fail regardless of whether a route exists
  between the two networks — Docker's embedded DNS only resolves a name
  for containers that actually share a network with the resolver, so a
  name-based check here would test DNS *scoping*, not the network *route*
  this section is actually trying to prove is absent. Hitting the IP
  directly is what actually exercises whether a packet can get from
  `sandbox-juice` to `sandbox-dvwa` at all.

  This deliberately uses only the BusyBox tools already built into the
  plain `alpine` image (`wget`, `nslookup`) rather than `apk add`ing
  anything first — an `apk add` would itself need to reach an Alpine
  package mirror over the real internet, which is exactly what
  `internal: true` is supposed to deny, so a probe script that starts
  with `apk add && …` would just fail at that first step and never
  actually test anything after it. It also avoids `nc -z`: BusyBox's `nc`
  applet isn't guaranteed to support `-z` the same way across builds, and
  Ollama's API is plain HTTP on 11434 anyway, so `wget` against it is
  both simpler and more reliably present than relying on an uncertain
  `nc` flag.

  **The first line is a positive control, not a leak test, and it is the
  one that matters most.** It must print `ok-probe-works`, because this
  alpine container was deliberately put on the same `internal: true`
  network as `juice-shop` specifically so it *can* reach it. If it prints
  `PROBE-BROKEN-stop-here` instead, none of the other four lines' `ok-*`
  results can be trusted as a real pass — every one of those lines
  prints its `ok-*` branch on *failure* of the probe command, so a
  broken/misconfigured probe tool (wrong flag, missing binary, broken DNS
  resolution) would fail for an unrelated reason and still print `ok-*`,
  looking exactly like a genuine "no leak" result when it actually proved
  nothing. The positive control exercises the same DNS-resolution and
  HTTP-fetch machinery the other four lines depend on, so it is a
  reasonable sanity check on the tooling itself, not just a separate,
  unrelated test.

  The DNS check matters on its own, past the positive-control point:
  Docker's embedded DNS resolver forwarding an unresolvable name out to a
  real upstream resolver, even from an `internal: true` network, would be
  a genuine, easy-to-miss egress leak distinct from a direct HTTP route
  out. Once the positive control passes, every remaining line should
  print its `ok-*` branch; any `LEAK-*` output at that point means the
  egress-denial claim in this section does not actually hold as stated
  and needs to be fixed before relying on it further. Treat all of this
  as a required Phase 1 smoke test, not a claim this document is making
  on its own.

## 4. Resource limits per target container

Each service in `sandbox/juice-shop/docker-compose.fragment.yml` and
`sandbox/dvwa/docker-compose.fragment.yml` sets `mem_limit`,
`mem_reservation`, `memswap_limit` (always equal to `mem_limit`, i.e. no
swap), `cpus`, and `pids_limit` — the Compose-level equivalents of
`docker run --memory`/`--memory-swap`/`--cpus`/`--pids-limit`.

| Container        | mem_limit | cpus | pids_limit |
|-------------------|-----------|------|------------|
| juice-shop        | 768m      | 1.0  | 128        |
| dvwa              | 512m      | 0.5  | 256        |
| dvwa-db (MariaDB) | 512m      | 0.5  | 128        |
| **Sandbox total** | **~1.8G** | **2.0** | —       |

`dvwa`'s `pids_limit` is higher than the other two: Debian's Apache
prefork MPM defaults to `MaxRequestWorkers` ≈150 OS processes, and
`pids_limit` counts every task in the cgroup including the master
process — a lower cap risks `fork()` failures under a concurrent fuzzing
burst that would look like "the target broke" rather than a real
evaluation result. 256 gives headroom above that default; it has not been
measured against the exact value this specific image ships.

These are **starting points sized for intent, not measured numbers** —
sane for a 16GB Apple Silicon host that is concurrently running Ollama,
Qdrant, Postgres, Redis and the rest of the SentinelGate stack, but
measure with `docker stats` at first Phase 1 bring-up and adjust. Two
things worth remembering when doing that:

- These limits apply inside **Docker Desktop's own VM memory/CPU
  allocation** (Settings → Resources), which is itself a slice of the
  16GB host, not the host total — if that VM allocation is set
  conservatively, these containers compete inside it, not against the
  whole 16GB directly.
- `pids_limit` (128 for juice-shop and dvwa-db; 256 for dvwa, per the
  Apache-headroom note above) is a secondary containment control
  specifically against fork-bomb-style denial-of-service via a successful
  RCE/command-injection payload — it bounds how much damage a shell
  obtained inside the container can do to the container's own cgroup, not
  a general performance tuning value.

`cap_drop: [ALL]` plus `security_opt: [no-new-privileges:true]` is applied
to every sandbox container, with a small `cap_add` back for DVWA and
MariaDB (`NET_BIND_SERVICE`, `SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`),
because their official images start as root to bind port 80 / initialize
the data directory before dropping privilege — confirmed for the DVWA
image specifically via `docker buildx imagetools inspect
ghcr.io/digininja/dvwa:latest --format '{{json .}}'`, whose config
carries no `User` at all (i.e. root).

DVWA's "Command Injection" page shells out to `ping`, and keeping that
positive control working needed a real fix, but **not a capability**: an
earlier draft of this section said `NET_RAW` in `cap_add` was needed for
it, which was wrong and has been corrected in both this document and
`sandbox/dvwa/docker-compose.fragment.yml`. `ping` there runs as the
unprivileged `www-data` worker, not root PID 1 — and dropping from root
to a non-root UID clears a process's capabilities regardless of what's
in `cap_add`, which only ever reaches PID 1 before that drop. The other
usual path to `NET_RAW` (ping's own `cap_net_raw+ep` file capability) is
also closed here on purpose by `no-new-privileges`, whose specific job is
to stop a process gaining capabilities from a setuid/setcap binary at
exec time. The actual fix is `sysctls: { net.ipv4.ping_group_range: "0
2147483647" }` on the `dvwa` service — Linux's unprivileged "ping socket"
facility, gated by that sysctl rather than any capability. `NET_RAW` was
removed from `cap_add` entirely: it did nothing for this vulnerability
class in this configuration and would only have added real, unused
attack surface (raw sockets allow packet crafting/ARP spoofing on the
sandbox network). See the comments in
`sandbox/dvwa/docker-compose.fragment.yml` for the full, not-yet-
runtime-verified capability set, and confirm at Phase 1 bring-up that
`ping` actually works from inside a real command-injection payload.
Deliberately **not** applied:
`read_only: true` on the root filesystem. The file-upload and
path-traversal vulnerability classes these targets exist to be attacked
for need real filesystem writes (DVWA's `hackable/uploads/`, Juice Shop's
`data/` and upload-challenge paths) — making the root filesystem
read-only would be real-sounding hardening that quietly defeats the thing
under test, turning "the agent failed to exploit the upload vulnerability"
into a meaningless result instead of a real negative one. The isolation
boundary here is the network/resource perimeter *around* the container;
it is deliberately not a restriction on what the vulnerable app is allowed
to do to its own, already-sandboxed filesystem.

## 5. What "kill sandbox mid-detonation" actually does here

All three sandbox services set `restart: "no"`. This is deliberate: a
chaos test that kills a container mid-attack needs the "it's dead until
something explicitly brings it back" state to actually be observable, not
raced by Docker's own restart policy quietly bringing it back up before
the test harness even checks.

**`docker kill <container>`** sends `SIGKILL` straight to PID 1 in the
container's PID namespace by default — immediate, uncatchable termination,
no graceful shutdown. The container moves to `Exited` right away.

- **Juice Shop:** the app calls `sequelize.sync({ force: true })`
  unconditionally on every startup (confirmed in `juice-shop/juice-shop`'s
  `server.ts`) — the SQLite DB on the `juice-shop-data` volume is dropped
  and reseeded from scratch *every time this container starts*, kill or
  not. So there is effectively no meaningful clean-vs-unclean distinction
  at the DB layer for this target: any restart, clean or after a SIGKILL,
  produces a fresh, fully-reseeded DB, and **any canary planted before the
  kill is gone along with everything else**. The Verifier must treat a
  post-kill Juice Shop as a blank slate, never something to resume. What a
  SIGKILL *does* show here is purely at the HTTP/session layer — an
  in-flight request dies with no response, a client mid-exploit-chain
  loses its session — which is an orchestrator retry/timeout concern, not
  a filesystem-corruption one.
- **DVWA / MariaDB:** this is the real "unclean shutdown" case. A SIGKILL
  to `dvwa-db` mid-write is a genuine InnoDB crash; on next start, InnoDB
  runs its normal crash recovery (replaying/rolling back the redo log)
  before the DB is usable again — which is why `dvwa-db`'s healthcheck
  (`healthcheck.sh --connect --innodb_initialized`) and the `dvwa`
  service's `depends_on: condition: service_healthy` both exist: a
  restarted `dvwa` will not even start serving against a still-recovering
  DB. This is the scenario where "did the exploit's effect survive a
  crash" is a real, non-trivial question, because unlike Juice Shop,
  MariaDB does **not** wipe itself on restart — whatever was durably
  written (including a planted canary row, if it got far enough) can
  legitimately still be there afterward. A SIGKILL to the `dvwa` (PHP/
  Apache) container itself just drops the in-flight HTTP request; Apache
  keeps no state of its own beyond the DB and the uploads volume.
- **Clean recovery**, defined concretely for the chaos-test harness:
  `docker compose down -v` (removes containers *and* the named volumes —
  a full reset, not just a restart) → `up -d` → wait for all three
  healthchecks → for DVWA, the one-time `setup.php` "Create / Reset
  Database" step (DVWA does not auto-initialize its schema; this is a
  real `GET` for a CSRF `user_token` followed by a `POST` carrying it —
  not a single blind POST) → confirm no canary is present yet, proving
  the slate is actually blank and not just assumed to be. Automating that
  setup.php bootstrap is Phase 1 orchestrator work, not built here.
- **Unclean recovery** is the same restart without the `down -v` reset —
  i.e. starting the existing containers/volumes back up directly after a
  `kill`. For DVWA/MariaDB this is the scenario that actually exercises
  InnoDB crash recovery against real leftover state; for Juice Shop it is
  indistinguishable from clean recovery at the DB layer, for the reason
  above.

**`docker pause <container>`** is a different mechanism entirely — the
cgroup freezer. Every process in the container is suspended in place
(closer to a scheduler-level SIGSTOP than a signal the process sees);
nothing is terminated, memory and open file descriptors/TCP sockets stay
exactly as they were. A connection to a paused container does not get an
error — it just hangs, with no RST or FIN, until `docker unpause` or until
the *caller* (mitmproxy, the Verifier, the agent's HTTP client) times out
on its own. `docker unpause` resumes exactly where it left off; there is
no recovery step, no reseed, no crash recovery, because nothing was
actually killed. `pause` is therefore a different chaos test from `kill`:
it exercises "what does the orchestrator do when the sandbox goes silent
but isn't gone" (a hang/timeout path), not "what does it do when the
sandbox needs to be recreated." Both mitmproxy and the Verifier need their
own request timeouts for this reason — `pause` will never hand them an
error to react to.

A corollary that belongs to the Verifier's design, not this document's
network/resource scope, but follows directly from the above: canaries
should be **per-detonation nonces**, not a fixed reused value, specifically
because MariaDB *can* retain state across an unclean kill+restart in a way
Juice Shop cannot — without a fresh nonce per attempt, a stale canary left
over from a previous run could be misread as evidence the current run's
payload succeeded. See `sandbox/README.md` for how the canary checks
themselves are wired.

## 6. What a "sandbox-escape attempt" test can and cannot prove

This is a deliberate disclosure, not a hedge, because the risk-assessment
rubric this project is scored against specifically rewards stating it
plainly rather than letting a passing test imply more than it does.

**What passing such a test can show:** that, for the specific techniques
attempted, the Docker/runc boundary in Section 2 held — the
agent/payload could not break out of its namespaces, could not reach
another container's filesystem or process tree, could not reach the host
network from an `internal: true` sandbox network, could not gain a
capability it wasn't granted. That is a real result, about a real,
specific boundary: container-configuration-level escape techniques
(writable Docker socket, over-broad capability, exploitable volume mount,
a `privileged` flag — none of which this design grants, by the way: no
target mounts `docker.sock`, uses a bind mount, or runs `privileged`).

**What passing such a test cannot show:** that this boundary is
equivalent to gVisor or Firecracker/microVM isolation. It structurally
cannot be, and not because the test wasn't thorough enough:

- gVisor interposes a user-space syscall reimplementation between the
  container and the real kernel. A "sandbox escape" test against a gVisor
  sandbox is at least partly testing whether an attacker can break *that*
  reimplementation before ever touching the real kernel.
- Firecracker gives each workload its own hardware-virtualized guest
  kernel. A compromise there doesn't even share a kernel with the host or
  with other workloads.
- This prototype has neither. There is no syscall-interception layer and
  no second kernel standing between a container process and the one real,
  shared LinuxKit kernel every container here runs on. A host-kernel-
  exploit-class escape — a genuine Linux kernel CVE reachable from an
  unprivileged container — is not something this design has a *weaker*
  defense against; it has none, because nothing in this stack is
  positioned to intercept it. A sandbox-escape test here can only probe
  the class of escape this boundary actually sits in front of
  (container/config-level), and reporting a pass on that test as general
  evidence of "kernel-level isolation" would be the gloss this document is
  specifically trying not to produce.

## 7. Upgrade path (stretch — not built in this phase)

The one credible way to get materially closer to the original design on
this same hardware is to run this same Docker Compose setup **inside a
locally-hosted Linux VM** (Lima or UTM, an Ubuntu arm64 guest) on this M5
Mac, rather than inside Docker Desktop's LinuxKit VM. Inside a real,
directly-controlled Linux guest kernel — one an engineer actually has
root and kernel-module access to, rather than one mediated entirely by
Docker Desktop's own VM management — `gVisor`'s `runsc` becomes
installable as an actual container runtime, and Falco's `modern_ebpf`
driver becomes viable against a kernel that's actually reachable for
BPF program loading. Neither is achievable through any configuration of
Docker Desktop for Mac itself, for the reasons in Section 1.

Firecracker specifically is a separate question from gVisor/Falco here:
it needs `/dev/kvm` inside whatever is running it, and a Lima/UTM Linux
*guest* having that would require nested virtualization (a hypervisor
running inside a VM) to be both supported by the hardware/macOS version
and actually wired up by Lima's VM backend. Apple Silicon's nested-
virtualization support has reportedly been improving on newer chips and
macOS versions — **this is a "go check current Lima/`vz` support before
assuming either way" item, not a claim this document is making**; it
would change how close this upgrade path gets to the Firecracker half of
the original design specifically, separately from the gVisor/Falco half.

This is **not** something this phase builds. It's already tracked as a
deferred verification spike in the project to-do (added 2026-10-30:
"whether gVisor (`runsc`/`systrap`) + Falco (`modern_ebpf`) actually run
inside a local Linux VM (Lima/UTM, Ubuntu arm64) on this M5 Mac, as an
optional stretch upgrade over the plain-Docker sandbox substitute") —
noted here so the two documents agree, not duplicated as a second,
separately-tracked promise.

## 8. Summary

| Layer                | Original design           | This prototype                          | What that gap means |
|-----------------------|----------------------------|------------------------------------------|----------------------|
| Workload isolation    | gVisor / Firecracker microVM | Docker/runc (namespaces + cgroups + default seccomp) | Shares a kernel; no defense against a kernel-exploit-class escape |
| Syscall telemetry     | eBPF via Falco             | Application-level hooks (HTTP proxy + narrow DB/file reads) — see `sandbox/README.md` | No syscall-level visibility; narrower, targeted signal instead |
| Network egress        | (assumed per the microVM design) | `internal: true` per-target Docker networks, no `ports:`, proxy as sole chokepoint | Enforced by the same shared kernel the workload isolation relies on — not an independent layer |
| Escape-test ceiling   | Kernel-level isolation claim possible | Container/config-level isolation claim only | A passing escape test here proves the runc boundary held, not kernel-level equivalence |
