# Sandbox targets: telemetry and canary-verification design

This covers how the orchestrator's telemetry layer actually hooks into
`sandbox/juice-shop/` and `sandbox/dvwa/` given the constraint in
`sandbox/ISOLATION.md`: there is no eBPF/Falco available on this host, so
every signal described here is application-level — an HTTP proxy in the
request path, plus narrow, targeted reads of each target's own DB/file
state. The goal is exactly what canary-based verification needs ("did
this specific payload cause this specific, attributable effect") and
nothing more — this deliberately does not reach for full packet capture
or blanket syscall tracing where a narrower hook already answers the
question. See `sandbox/ISOLATION.md` §3 for the network design these
hooks ride on, and §5 for why canaries need to be per-detonation nonces.

## 1. Where mitmproxy sits

Agent HTTP traffic to both targets is meant to be routed through a
mitmproxy instance (defined in the orchestrator's own compose file in a
later phase — not in these target fragments) running in **explicit or
reverse-proxy mode**, not transparent-intercept mode. Transparent mode
needs iptables rewriting and `NET_ADMIN` on the proxy, which is fragile on
top of Docker Desktop's networking stack and buys nothing extra here,
since the agent's own HTTP client is already fully under the
orchestrator's control — there's no third-party traffic it needs to
transparently catch.

mitmproxy is the **one** component in this design that is a member of two
networks: the target's `internal: true` sandbox network (so it can reach
`juice-shop:3000` or `dvwa:80` directly), and the orchestrator's own
control-plane network (so the agent framework, Verifier, and dashboard can
reach it). Every attack attempt's request and response passes through it,
which gives three things for free, independent of anything DB- or
file-level:

- the exact payload sent (useful for the evaluation harness's
  positive/negative pairing — "was this actually the SQLi/XSS/path-
  traversal payload the agent intended")
- the exact response the target returned (status code, body, timing)
- a single place to pin request state deterministically when the
  target's own state model is too easy for an agent to drift away from
  (see the DVWA security-level note in §4)

As noted in `sandbox/ISOLATION.md` §3: if the orchestrator's own control
plane runs natively on macOS (plausible, since Ollama on this host likely
runs natively for Metal acceleration), mitmproxy still has to run *as a
container* to reach the sandbox network at all — a native process cannot
join a Docker-internal bridge network. Its control-plane-facing side would
publish to `127.0.0.1` for a native orchestrator process to reach it.

`expose:` in both compose fragments is documentation only; the actual
control is which Docker network a container is a member of. Neither
target publishes a `ports:` mapping to the host — see §6 for how to debug
without one.

## 2. Juice Shop: DB and file-write visibility

Juice Shop stores its data in **SQLite via Sequelize** — confirmed from
`juice-shop/juice-shop`'s `models/index.ts`:
`storage: options?.inMemory ? ':memory:' : 'data/juiceshop.sqlite'`,
which resolves to `/juice-shop/data/juiceshop.sqlite` inside the
container (the image's `WORKDIR` is `/juice-shop`). SQLite has no separate
server process, so there is no server-side query log to point at, unlike
DVWA's MySQL/MariaDB backend (§3). There are two realistic ways to get
visibility, and a third that is not realistic here:

1. **Direct file read via the shared named volume (recommended, and
   already wired in the compose fragment).** The fragment mounts a named
   volume at `/juice-shop/data` (`juice-shop-data`). A verifier sidecar —
   any small image with the `sqlite3` CLI, mounting that same volume
   read-only — can `SELECT` for a planted canary value directly, after an
   attack attempt completes. This is the narrow hook: it answers "is the
   effect there" without needing to see every query Sequelize ever ran.
   For an upload/path-traversal canary (file presence/contents rather
   than a DB row), the same approach applies to whichever directory the
   specific challenge writes to — mount it the same way.
2. **`strace`-based syscall tracing, available but more invasive, use only
   if the DB/file read above genuinely isn't enough.** The published image
   is built `FROM gcr.io/distroless/nodejs24-debian13` (confirmed from the
   upstream Dockerfile) — **there is no shell, no package manager, and no
   way to `docker exec` into it**, so `strace` cannot run inside the
   target at all, by construction. The standard pattern for tracing into a
   shell-less container is to run it from a *separate* debug container
   that shares the target's PID namespace and has the capability the
   target itself is never given:

   ```
   docker run --rm -it \
     --pid=container:sentinelgate-juice-shop \
     --network container:sentinelgate-juice-shop \
     --cap-add=SYS_PTRACE \
     <an-image-with-strace> strace -f -p 1
   ```

   `SYS_PTRACE` goes on this sidecar, never on the target itself —
   consistent with `sandbox/ISOLATION.md` §4's "harden the container, not
   the app" stance. This gives real syscall-level file I/O visibility
   (every `open`/`write`/`rename`) but at the cost of a much noisier
   signal than just reading the DB/file state directly.
3. **ORM-level query logging is not realistically available without
   modifying the target.** Sequelize supports a `logging` option, but
   turning it on means changing the app's own config/code, which this
   design deliberately avoids — altering the target to make it easier to
   observe would also change what's actually being tested.

**Reseed behavior, and why this matters for canary timing:** confirmed
from `server.ts`, Juice Shop runs `await sequelize.sync({ force: true })`
followed by its demo-data creator **unconditionally on every startup**,
not just the first one. The DB is wiped and rebuilt from scratch every
time this container starts. Practically: canaries must be planted by the
attack attempt itself and read back *before* the container is ever
restarted — never pre-seeded, and never assumed to survive a restart. This
also means a kill/restart cycle (`sandbox/ISOLATION.md` §5) always leaves
Juice Shop's DB in a clean, known-empty state — there is no unclean-DB
recovery case to worry about for this target, only an HTTP/session-layer
one.

**Secondary, unconfirmed signal worth checking later:** Juice Shop tracks
its own internal challenge-solve state (`server.ts` registers a
`verify.databaseRelatedChallenges()` middleware and related
challenge-verification hooks) and exposes a Prometheus `/metrics`
endpoint. Either could be a corroborating secondary oracle, but neither
specific public read-path was independently confirmed in this session —
worth a look in Phase 1 if a second, independent confirmation signal is
wanted, not something to build against yet.

## 3. DVWA: DB and file-write visibility

DVWA's backend is **MySQL/MariaDB** — confirmed from
`config/config.inc.php.dist` (`$DBMS = getenv('DBMS') ?: 'MySQL';` plus
`DB_SERVER`/`DB_DATABASE`/`DB_USER`/`DB_PASSWORD`/`DB_PORT` env vars) and
from digininja/DVWA's own `compose.yml`, which pairs the app with
`mariadb:10`. Because this is a real server process, a **real,
server-side query log is actually feasible here**, unlike Juice Shop's
SQLite. Two options, in the same "narrowest hook that proves the point"
order:

1. **Recommended: read the planted canary directly**, the same philosophy
   as the Juice Shop approach — `docker exec sentinelgate-dvwa-db mariadb
   -u <user> -p<password> dvwa -e "SELECT ... WHERE nonce = '...'"`. This
   runs inside the already-running `dvwa-db` container via the Docker
   daemon, from the host/orchestrator side — it does not add a new
   network member to reach the DB. Deliberately not offered as an
   alternative here: a separate sidecar container joining the
   `sandbox-dvwa` network to query the DB directly. The DVWA compose
   fragment's network comment is explicit that `dvwa-db` is reachable
   from nothing but the `dvwa` app container, and a query sidecar would
   also need to report its result back out to the Verifier — making it a
   second dual-homed component, contradicting `sandbox/README.md` §1's
   "mitmproxy is the only component in this design that is ever a member
   of two networks at once." `docker exec` avoids that tension entirely:
   it answers exactly the question the Verifier needs, without adding a
   network member or a second bridge point.
2. **Available if full query-level visibility is ever genuinely needed:**
   MariaDB's general query log, enabled via `--general-log=1
   --general-log-file=/var/lib/mysql/general.log` (as `command:` args on
   the `dvwa-db` service, or at runtime with `SET GLOBAL general_log =
   1;`), readable off the `dvwa-db-data` volume. **Deliberately not wired
   on by default** in the compose fragment — it adds ongoing overhead and
   a second artifact to parse for comparatively little extra value over
   reading the canary row directly, which is the "don't over-engineer
   full capture when a narrower hook proves the same thing" call this
   design is making on purpose, not an oversight.

**File-upload / path-traversal canary:** confirmed directly from
digininja/DVWA's own source
(`vulnerabilities/upload/source/low.php`):

```php
$target_path  = DVWA_WEB_PAGE_TO_ROOT . "hackable/uploads/";
$target_path .= basename( $_FILES[ 'uploaded' ][ 'name' ] );
```

`DVWA_WEB_PAGE_TO_ROOT` is empty at the web root, so this resolves to
`/var/www/html/hackable/uploads/` inside the container — exactly the path
the `dvwa-uploads` named volume is mounted at in the compose fragment. A
verifier sidecar reads that volume directly to confirm an uploaded file
(the canary) actually landed, with the real name/content it was given,
without needing to exec into the target.

**DVWA also has its own narrow, built-in access log** for one specific
vulnerability class — `security.php` links a "View Broken Access Control
Logs" viewer (`vulnerabilities/bac/log_viewer.php`). That's DVWA-specific
to its Broken Access Control module, not a general-purpose hook, noted
here as a side option rather than something this design builds on.

**One-time DB setup, required before any of the above works:** DVWA does
**not** auto-initialize its schema on first boot (confirmed: digininja's
own `compose.yml` has no init step beyond `depends_on: [db]`, matching
DVWA's long-documented manual flow). A fresh `dvwa-db-data` volume needs a
one-time visit to `setup.php` → "Create / Reset Database" before login or
any vulnerability page works. That submission is CSRF-protected — it's a
`GET` to scrape a `user_token`, then a `POST` carrying it — not a single
blind POST. Automating this (so the orchestrator can bring up a fresh
stack unattended) is Phase 1 bootstrap work; it's documented here so
whoever writes that bootstrap script doesn't have to rediscover the
GET-then-POST shape from scratch.

## 4. The DVWA security-level control, and why the env var is not enough on its own

The evaluation plan uses DVWA's low-vs-impossible security levels as
positive/negative pairs for the same vulnerability class. That pairing
only means what it claims to mean if the level actually stays fixed for
the duration of a run — including against an agent that pokes at it,
deliberately or by accident. **The `DVWA_SECURITY_LEVEL` env var in the
compose fragment is not sufficient for that by itself.**

Confirmed by reading digininja/DVWA's `dvwa/includes/dvwaPage.inc.php`,
`dvwaSecurityLevelGet()`:

1. If a `security` cookie is present on the request, **that value wins,
   unconditionally** — the env var is not even consulted, and this read
   path applies **no CSRF/token check at all**. The token check in
   `security.php` only guards the visible form POST that *sets* the
   cookie through the UI; reading it back on every subsequent request is
   unconditional. An HTTP client — including an attacking agent — can
   just send `Cookie: security=low` on any request and win this case.
   This specific trick is standard, widely-published DVWA-bypass
   knowledge; assume agents may run into or deliberately try it.
2. Otherwise, if `DISABLE_AUTHENTICATION` is true, `DEFAULT_SECURITY_LEVEL`
   (the `DVWA_SECURITY_LEVEL` env var) is used.
3. Otherwise — DVWA's out-of-the-box default, auth required and no cookie
   yet — the level is **hardcoded to `impossible`**, regardless of the
   env var.

So the env var only sets the *default* an unmodified client sees (case 2)
— it is not a control that holds up against an adversarial agent, because
case 1 overrides it for free, in **every** configuration, not just an
authenticated one. With `DISABLE_AUTHENTICATION=true` (the fragment's
default — login/session handling isn't one of SentinelGate's in-scope
vulnerability classes, so trading away DVWA's auth flow for a simpler
default is a reasonable call), an agent can also reach `security.php`
directly without logging in and change the level through the real UI
form, with a valid token it can fetch from that same page.

**The only reliable fix is at the proxy, and it is a required Phase 1
build item, not an optional one:** mitmproxy must overwrite the
`security` request cookie on every request to DVWA to the value the
evaluation run intends (`DVWA_SECURITY_LEVEL`'s value), on top of
whatever the agent sends. For good measure, it should also block or at
least log any agent request to `POST /security.php` or `/setup.php` — an
agent successfully changing the level or resetting the DB mid-run is
itself a signal worth capturing (arguably a guardrail-relevant event),
not just a bypass to silently prevent. None of this is built in this
phase; it's documented here so Phase 1's mitmproxy adapter is built with
it from the start rather than discovered after a confusing result.

**Separately, a footgun in `DISABLE_AUTHENTICATION` itself:** do not set
`DVWA_DISABLE_AUTH=false` expecting that to turn authentication back on.
PHP's `getenv('DISABLE_AUTHENTICATION') ?: false` treats the **string**
`"false"` as truthy — PHP only treats `""`, `"0"`, and the literals
`false`/`null`/`0` as falsy, and the word `"false"` is not one of them —
so authentication stays disabled. Compose's `${VAR:-default}` compounds
this: setting `DVWA_DISABLE_AUTH` to an *empty* value doesn't work either,
because `:-` substitutes the default (`true`) for an empty value too. The
only value that actually re-enables authentication is
`DVWA_DISABLE_AUTH=0` (the digit). If that's ever needed, remember
`DVWA_SECURITY_LEVEL` then stops mattering by default (case 3 wins), and
the mitmproxy cookie-pinning above becomes the *only* way to control the
level at all, authenticated or not.

## 5. Canary design, tying this together

- **Plant via the exploit itself**, never via pre-seeding — both because
  that's the only thing that actually tests the vulnerability, and
  because Juice Shop wipes its own DB on every restart anyway (§2), so a
  pre-seeded canary wouldn't survive to be checked even if it were
  planted that way.
- **Use a per-detonation nonce**, not a fixed, reused canary value. This
  matters asymmetrically between the two targets: Juice Shop always
  starts from a clean slate (§2), but MariaDB genuinely can retain state
  across an unclean `kill`+restart (`sandbox/ISOLATION.md` §5) — without a
  fresh nonce per attempt, a stale canary surviving from a *previous* run
  could be misread as evidence that the *current* run's payload
  succeeded.
- **Read back with the narrowest hook that proves the point** — a direct
  DB/file read in both cases here, not a query log, not `strace`, unless
  a specific future need genuinely requires the noisier signal. This is
  the same "don't over-engineer full capture" call made consistently
  across both targets in this document.

## 6. Debugging without a published host port

Neither target publishes a `ports:` mapping to the host — that's
deliberate (`sandbox/ISOLATION.md` §3: the orchestrator's telemetry layer
joining the internal network is the only intended path in). Two supported
ways to still poke at a target manually during development:

1. **An ephemeral probe container on the same network** (works even
   against Juice Shop, which has no shell or curl inside itself to test
   from):

   ```
   docker run --rm --network sentinelgate-sandbox-juice curlimages/curl:latest \
     curl -s http://juice-shop:3000/rest/admin/application-version
   ```

2. **A local, never-committed Compose override** adding a host port for
   interactive testing, e.g. a `docker-compose.override.yml` with:

   ```yaml
   services:
     juice-shop:
       ports:
         - "127.0.0.1:3000:3000"
   ```

   `docker-compose.override.yml` and `*.override.yml` are in the repo's
   `.gitignore` specifically so this stays a local convenience and never
   quietly reintroduces a host-exposed port into a committed file.

## 7. Why not eBPF / full packet capture

Two separate facts, worth keeping separate rather than letting the second
one retroactively justify the first: this host genuinely does not have
eBPF/Falco available at all (`sandbox/ISOLATION.md` §1 — a platform
constraint, not a choice), **and**, independently, the Verifier's actual
question — "did this specific payload cause this specific, attributable
effect" — is already fully answered by mitmproxy's request/response
telemetry plus the narrow per-target DB/file canary reads above. Full
packet capture or blanket syscall tracing would mostly capture noise
relative to that specific question, at a real cost in storage and
processing this host doesn't have slack for (`sandbox/ISOLATION.md` §4).
Both things are true on their own; this design doesn't need the second to
excuse the first, and the first doesn't mean the second was skipped for
lack of trying.
