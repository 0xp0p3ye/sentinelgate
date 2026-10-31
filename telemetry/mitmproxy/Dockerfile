# telemetry/mitmproxy/Dockerfile
#
# SentinelGate egress-bridge image: the SOLE network path between the
# orchestrator and the sandboxed juice-shop/dvwa targets (the top-level
# docker-compose.yml wires this image's container onto `core` + both
# internal-only sandbox networks -- see that file's own comment on the
# `mitmproxy` service). This image's job is to make that bridge actually
# ENFORCE policy (target allowlist, DVWA security-level cookie pin, flow
# logging for the Verifier) rather than just relay bytes -- the addon in
# ./addons/ is what does that; this file just assembles the image around it.
#
# Base image: mitmproxy/mitmproxy, pinned to 12.3.1 by tag. Confirmed
# 2026-10-31, via `docker buildx imagetools inspect` (a registry metadata
# query only -- no layers pulled, nothing run, for that specific check)
# followed by an actual `docker pull`/`docker run --rm ... --version` of
# this exact tag to read its real --help/--options output (see this
# component's build write-up for the full verification trail): the
# `12.3.1` tag and `latest` resolve to the IDENTICAL multi-arch
# (linux/amd64 + linux/arm64) manifest-list digest,
#   sha256:2711066c855659b5af8b1dbb84494ed3eff69b42ece439c60b4fe09a2db829d4
# Pinning the version tag (not `latest`) matches this repo's own stated
# convention for every other service image (qdrant:v1.12.4,
# postgres:16-alpine, bkimminich/juice-shop:v20.3.0, mariadb:10.11).
FROM mitmproxy/mitmproxy:12.3.1@sha256:2711066c855659b5af8b1dbb84494ed3eff69b42ece439c60b4fe09a2db829d4

# --- Addon + default allowlist --------------------------------------------
# policy_core.py is pure stdlib logic with zero `mitmproxy` import -- it is
# unit-tested directly by telemetry/mitmproxy/tests/test_policy_addon.py on
# the HOST Python (which has no mitmproxy installed at all). sentinelgate_
# policy.py is the actual mitmproxy addon (imports mitmproxy + policy_core
# as a sibling module) and is what -s below loads.
COPY addons/policy_core.py addons/sentinelgate_policy.py /addons/

# Baked-in default allowlist so this container is immediately functional
# against the top-level docker-compose.yml exactly as it stands today --
# that file mounts no /config volume and sets no SENTINELGATE_* env vars on
# the mitmproxy service. SENTINELGATE_ALLOWLIST_PATH below still lets an
# operator override this with a different bind-mounted file (a different
# target set, or the real guardrails config) without rebuilding the image.
COPY example-allowlist.json /config/allowlist.json

# --- Runtime defaults (every one of these is overridable via `environment:`
#     in Compose without rebuilding the image) -------------------------------
# Deliberately NOT setting SENTINELGATE_DVWA_SECURITY_LEVEL here, even
# though "low" is its documented default: sentinelgate_policy.py's own
# fallback chain is `SENTINELGATE_DVWA_SECURITY_LEVEL -> DVWA_SECURITY_LEVEL
# -> "low"` (policy_core.normalize_dvwa_security_level(None) already
# returns "low"). Baking a concrete ENV value for the FIRST variable in
# that chain into the image would make `os.environ.get(...) or
# os.environ.get("DVWA_SECURITY_LEVEL")` always short-circuit on this
# image's own default and never fall through to read DVWA_SECURITY_LEVEL
# at all -- silently defeating the one thing that fallback exists for
# (letting an operator who only sets DVWA_SECURITY_LEVEL=impossible, to
# match the dvwa service's own env var name, still have it reach this
# proxy). Caught by re-reading this file's own ENV block against the
# Python fallback logic, not found any other way.
ENV SENTINELGATE_ALLOWLIST_PATH=/config/allowlist.json \
    SENTINELGATE_DVWA_TARGET_ID=dvwa \
    SENTINELGATE_FLOW_LOG_DIR=/flows \
    PYTHONUNBUFFERED=1

# /flows is where docker-compose.yml's `mitmproxy` service now bind-mounts a HOST directory
# (./.sentinelgate/flows -- see that file's own comment on the mitmproxy `volumes:` entry; this
# used to be a plain named volume, `mitmproxy-flows`, before a host-native orchestrator needed a
# real host path to read it from). The copy-up reasoning below is still correct and still worth
# keeping -- it is exactly why this RUN line exists -- but it only actually APPLIES to a named
# volume's first mount. A bind mount does not copy up anything from the image at all; it masks
# this directory (ownership/mode included) with whatever already exists at the host source path,
# full stop. Confirmed empirically on this project's actual dev host (Docker Desktop on macOS):
# both a plainly `mkdir -p`'d host directory (default perms, owned by the host user, no explicit
# chown/chmod) AND letting Docker auto-create it fresh on first `up` (no pre-create step at all)
# were still writable by this image's unprivileged `mitmproxy` user (uid 1000) once bind-mounted
# -- Docker Desktop's bind-mount layer does not enforce strict host-uid-must-match-container-uid
# semantics the way a bare-metal Linux bind mount would. On Linux (a CI runner, a Linux dev
# host), that strict enforcement DOES apply: a plain `mkdir -p` by ANY non-uid-1000 host user
# (root included -- Docker's own auto-create is root:root mode 0755) leaves uid 1000 with only
# `r-x` ("other"), not write access, on this directory -- confirmed live what that actually does
# to this image: mitmweb logs the addon's real `PermissionError: ... '/flows/bodies'` traceback
# from this exact `__init__` codepath and then EXITS THE CONTAINER (exit 1) rather than falling
# back to proxying with the addon unloaded -- FAILS CLOSED, not open (a subsequent proxied
# request got connection-refused, confirmed via a throwaway
# `--mount type=tmpfs,destination=/flows,tmpfs-mode=0755` run of this image). Run, on the HOST,
# before `docker compose up` there:
#   mkdir -p .sentinelgate/flows && sudo chown 1000:1000 .sentinelgate/flows
# (README.md's "Running the full stack" section says the same, including the no-`sudo` fallback).
# This RUN line is harmless but inert against a bind mount either way; it is kept because
# reverting to a named volume (for a fully-containerized deployment with no host-native reader,
# say) should not also require
# re-adding it.
RUN mkdir -p /flows/bodies && chown -R mitmproxy:mitmproxy /flows

EXPOSE 8080 8081

# Deliberately no `USER` directive here -- see the /flows comment above:
# the base image's own entrypoint needs to start as root to perform that
# usermod/gosu privilege-drop dance, and ends up running the real process
# as the unprivileged `mitmproxy` user (uid 1000) regardless of what this
# file does. Adding `USER mitmproxy` here would make the entrypoint's own
# drop-privileges step itself fail -- a net loss, not a hardening gain.
#
# mitmweb, not mitmdump: mitmdump has NO web/flow API in this version at
# all (confirmed via `mitmdump --help`/`--options` against the pulled
# 12.3.1 image -- there is no --web-* flag family for it; those only exist
# under `mitmweb --help`). mitmweb is mitmdump's drop-in superset for this
# exact case: identical addon-loading (-s) and proxy listener, PLUS the
# web UI/flow API docker-compose.yml's own comment says port 8081 is for
# ("mitmproxy web UI / flow API, for the Verifier's telemetry reads"). See
# telemetry/mitmproxy/FLOW_LOG_FORMAT.md for why the Verifier's actual
# STABLE contract is the JSONL files under /flows, not this web API --
# mitmweb keeps its flow store in memory (lost on container restart, and a
# real OOM risk against this container's 256m mem_limit on a long scan
# with many flows) and is documented there as a convenience/debug surface
# only, reachable at 127.0.0.1:8081 per docker-compose.yml's port mapping.
# No web_password is configured, but mitmweb still gates the UI/API behind
# a random per-run token embedded in its own startup-log URL (confirmed by
# actually running this image: "Web server listening at
# http://0.0.0.0:8081/?token=<hex>") -- acceptable here because that port
# is published loopback-only and the token is only as reachable as this
# container's own logs, consistent with every other credential-light
# service in this "local dev/prototype stack" (docker-compose.yml's own
# header comment), not because auth was overlooked.
#
# Every flag below was confirmed against `mitmweb --help`/`--options` run
# directly against the pulled 12.3.1 image, not guessed from memory or
# older mitmproxy docs/tutorials (mitmproxy's web-UI/flow-dump flags have
# changed across major versions):
#   --mode regular            explicit forward-proxy mode, matching
#                              sandbox/README.md Sec1's explicit design
#                              choice (not transparent-intercept). This is
#                              also mitmproxy's own default -- passed
#                              explicitly so it is documented, not implicit.
#   --listen-host/-port       proxy bind address; default listen_host is
#                              '' (all interfaces) per `--options`, passed
#                              explicitly anyway to match this image's own
#                              ExposedPorts (8080/8081) and the brief's ask.
#   --web-host/-port          mitmweb's web UI + flow API bind address;
#                              default web_host is 127.0.0.1 (confirmed via
#                              `--options`), which would NOT be reachable
#                              through docker-compose.yml's published
#                              "127.0.0.1:8081:8081" port mapping from
#                              OUTSIDE this container's own network
#                              namespace -- must be 0.0.0.0 here.
#   --no-web-open-browser      there is no browser in this container;
#                              web_open_browser defaults to true and would
#                              otherwise attempt (harmlessly fail, but
#                              pointlessly) to open one on every start.
#   --no-rawtcp                disables raw TCP passthrough entirely. This
#                              proxy has no legitimate use for it (every
#                              real target_allowlist entry is plain HTTP);
#                              leaving it enabled would be exactly the kind
#                              of non-HTTP tunnel the addon's request()
#                              hook can never inspect. Belt-and-suspenders
#                              alongside the addon's own http_connect()
#                              (denies every CONNECT outright) and
#                              server_connect() (re-checks the allowlist
#                              against the real resolved address
#                              immediately before any upstream socket
#                              opens, for every flow type) -- see
#                              addons/sentinelgate_policy.py's module
#                              docstring for the full reasoning.
#   -s                         loads the addon. sentinelgate_policy.py adds
#                              its own directory to sys.path itself before
#                              importing its sibling policy_core module, so
#                              this doesn't depend on how any particular
#                              mitmproxy version resolves -s script imports.
CMD ["mitmweb", \
     "--mode", "regular", \
     "--listen-host", "0.0.0.0", "--listen-port", "8080", \
     "--web-host", "0.0.0.0", "--web-port", "8081", \
     "--no-web-open-browser", \
     "--no-rawtcp", \
     "-s", "/addons/sentinelgate_policy.py"]
