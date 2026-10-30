"""SentinelGate mitmproxy addon -- glue between mitmproxy's hook API and
the pure decision logic in `policy_core.py` (same directory).

Loaded via the Dockerfile's CMD: `mitmweb ... -s /addons/sentinelgate_policy.py`.
This file intentionally contains as little logic as possible: every
allow/deny, cookie-pin, and path-classification DECISION is made in
`policy_core.py` and just applied here. See that module's docstring for
the ground-truth docs this implements.

Three mitmproxy hooks enforce the target allowlist, in increasing order of
"how hard is this to bypass":
  - `request()`   -- the PRIMARY enforcement point. Produces the clean,
                      documented 403 JSON body telemetry/mitmproxy's own
                      FLOW_LOG_FORMAT.md and the task that built this
                      component both call for. Also where the DVWA cookie
                      pin and security.php/setup.php blocking happen.
  - `http_connect()` -- unconditionally denies every CONNECT. No target in
                      this project's allowlist is ever https:// (confirmed
                      from both sandbox/*/docker-compose.fragment.yml --
                      juice-shop:3000 and dvwa:80 are both plain HTTP), so a
                      CONNECT tunnel is never something a legitimate request
                      needs, and its post-tunnel bytes are raw TCP that
                      request() never sees at all.
  - `server_connect()` -- defense-in-depth backstop. Fires for EVERY
                      upstream TCP connection mitmproxy is about to open,
                      for any flow type, immediately before it opens --
                      confirmed directly from mitmproxy 12.3.1's own
                      `mitmproxy/proxy/server_hooks.py` docstring: "Setting
                      data.server.error kills the connection." This re-runs
                      the identical `evaluate_destination()` decision
                      against the address mitmproxy is about to dial.
                      CONFIRMED LIVE during this build (a throwaway
                      internal-network + `traefik/whoami` container
                      aliased `dvwa`, proxied through a real, built image):
                      `data.server.address[0]` is still the HOSTNAME
                      string at this point, not yet a resolved IP -- a
                      plain allowed request reached `dvwa` successfully,
                      which could only happen if this hook's own
                      `evaluate_destination()` call matched it by hostname
                      against the allowlist. That means mitmproxy performs
                      its OWN DNS resolution for the real connection AFTER
                      this hook returns -- so this backstop NARROWS the
                      DNS-rebinding window between request()'s check and
                      the real connection, it does not fully CLOSE it (an
                      earlier draft of this comment overclaimed "closing").
                      This is an accepted, bounded gap, not a fix deferred:
                      the only two hostnames a `sandbox-private` allowlist
                      entry can legitimately resolve through in this
                      project are `juice-shop`/`dvwa`-style Docker Compose
                      service names, resolved by Docker's own embedded
                      per-network DNS server -- an attacker reachable only
                      through the sandboxed target app has no path to
                      inject or alter what that embedded resolver answers
                      for those names (it is not an attacker-influenced
                      upstream DNS server), so the rebinding scenario this
                      backstop exists for in the first place (per
                      guardrails/POLICY.md Sec3.2) is not realistically
                      exploitable against it even with the narrowed, not
                      fully closed, window.
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

# Make the sibling pure-logic module importable regardless of how mitmproxy
# resolves `-s` script imports in a given version -- belt-and-suspenders,
# cheap, and makes this file's own import behavior independent of that
# mitmproxy internal.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy_core as core  # noqa: E402

from mitmproxy import ctx, http  # noqa: E402

DEFAULT_FLOW_BODY_MAX_BYTES = 65536  # 64 KiB per body; see FLOW_LOG_FORMAT.md


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


class SentinelGatePolicy:
    def __init__(self) -> None:
        self.allowlist_path = Path(os.environ.get("SENTINELGATE_ALLOWLIST_PATH", "/config/allowlist.json"))
        self.flow_log_dir = Path(os.environ.get("SENTINELGATE_FLOW_LOG_DIR", "/flows"))
        self.dvwa_target_id = os.environ.get("SENTINELGATE_DVWA_TARGET_ID", "dvwa")
        self.bootstrap_token = os.environ.get("SENTINELGATE_BOOTSTRAP_TOKEN") or None
        self.body_max_bytes = _env_int("SENTINELGATE_FLOW_BODY_MAX_BYTES", DEFAULT_FLOW_BODY_MAX_BYTES)

        level_raw = os.environ.get("SENTINELGATE_DVWA_SECURITY_LEVEL") or os.environ.get("DVWA_SECURITY_LEVEL")
        self.dvwa_security_level, level_was_valid = core.normalize_dvwa_security_level(level_raw)

        self._lock = threading.Lock()
        self._allowlist: list[core.AllowlistEntry] = []
        self._allowlist_mtime: Optional[float] = None
        self._forbidden_ips: set[str] = set()
        self._forbidden_networks: list = []

        self._reload_allowlist(initial=True)
        self._refresh_forbidden_set()

        if not level_was_valid and level_raw is not None:
            self._warn(
                f"SENTINELGATE_DVWA_SECURITY_LEVEL/DVWA_SECURITY_LEVEL={level_raw!r} is not one of "
                f"{core.VALID_DVWA_SECURITY_LEVELS}; falling back to {self.dvwa_security_level!r}"
            )

        self.flow_log_dir.mkdir(parents=True, exist_ok=True)
        (self.flow_log_dir / "bodies").mkdir(parents=True, exist_ok=True)

    # -- logging helpers (fall back to stderr if ctx.log isn't wired, e.g. under a bare script import) --
    def _warn(self, msg: str) -> None:
        try:
            ctx.log.warn(f"[sentinelgate_policy] {msg}")
        except Exception:
            print(f"[sentinelgate_policy] WARN: {msg}", file=sys.stderr)

    def _info(self, msg: str) -> None:
        try:
            ctx.log.info(f"[sentinelgate_policy] {msg}")
        except Exception:
            print(f"[sentinelgate_policy] {msg}", file=sys.stderr)

    # -- allowlist (re)loading --------------------------------------------------
    def _reload_allowlist(self, initial: bool = False) -> None:
        try:
            mtime = self.allowlist_path.stat().st_mtime
        except OSError as exc:
            if initial:
                self._warn(
                    f"could not stat allowlist at {self.allowlist_path}: {exc} -- starting with an "
                    f"EMPTY allowlist (fail-closed: every request denied until this is fixed)"
                )
                with self._lock:
                    self._allowlist = []
            return
        if not initial and self._allowlist_mtime == mtime:
            return
        try:
            entries = core.load_allowlist(self.allowlist_path)
        except Exception as exc:
            self._warn(f"failed to (re)load allowlist from {self.allowlist_path}: {exc} -- keeping previous allowlist in place")
            return
        with self._lock:
            self._allowlist = entries
            self._allowlist_mtime = mtime
        self._info(f"loaded {len(entries)} target_allowlist entries from {self.allowlist_path}: {[e.target_id for e in entries]}")

    def _refresh_forbidden_set(self) -> None:
        forbidden_ips = core.discover_dns_forbidden_ips()
        forbidden_ips |= core.discover_default_gateway_ips()
        forbidden_ips |= core.discover_self_ips()
        forbidden_networks = core.discover_default_route_subnets()
        with self._lock:
            self._forbidden_ips = forbidden_ips
            self._forbidden_networks = list(forbidden_networks)
        self._info(f"forbidden-IP denylist: {sorted(forbidden_ips)}; forbidden networks: {sorted(str(n) for n in forbidden_networks)}")

    # -- mitmproxy lifecycle hooks ------------------------------------------
    def load(self, loader) -> None:  # noqa: ANN001 - mitmproxy's own Loader type
        # Nothing to register: all configuration here is env-var driven
        # (docker-compose.yml's mitmproxy service sets none today -- see
        # this component's final write-up for why that matters for
        # SENTINELGATE_DVWA_SECURITY_LEVEL specifically). This hook exists
        # anyway, empty, because it's the conventional place other bundled
        # mitmproxy addons declare options, and an empty-but-present load()
        # is cheap documentation that nothing was simply forgotten.
        pass

    def running(self) -> None:
        self._info(
            f"SentinelGate policy addon active -- allowlist={self.allowlist_path} "
            f"({len(self._allowlist)} entries), dvwa_target_id={self.dvwa_target_id!r}, "
            f"dvwa_security_level={self.dvwa_security_level!r}, flow_log_dir={self.flow_log_dir}, "
            f"bootstrap_bypass={'ENABLED' if self.bootstrap_token else 'disabled (no SENTINELGATE_BOOTSTRAP_TOKEN set)'}"
        )

    # -- HTTP request/response/error ----------------------------------------
    def request(self, flow: http.HTTPFlow) -> None:
        if flow.response or flow.error or not flow.live:
            return
        self._reload_allowlist()

        scheme = flow.request.scheme
        host = flow.request.host  # NOT pretty_host -- see policy_core.evaluate_destination's
        port = flow.request.port  # docstring: the Host header is spoofable in an adversarial context.
        path = flow.request.path

        control = core.extract_control_headers(dict(flow.request.headers))
        # Strip every X-SentinelGate-* control header before the request
        # ever reaches the sandboxed target app -- these are orchestrator/
        # proxy-internal metadata, not something juice-shop/dvwa should see
        # or be able to reflect back.
        for name in list(flow.request.headers.keys()):
            if core.is_control_header(name):
                del flow.request.headers[name]

        with self._lock:
            allowlist = list(self._allowlist)
            forbidden_ips = set(self._forbidden_ips)
            forbidden_networks = list(self._forbidden_networks)

        decision = core.evaluate_destination(
            scheme,
            host,
            port,
            allowlist=allowlist,
            resolve=core.resolve_hostname,
            forbidden_ips=forbidden_ips,
            forbidden_networks=forbidden_networks,
        )

        flow_id = flow.id or str(uuid.uuid4())
        flow.metadata["sentinelgate_flow_id"] = flow_id
        flow.metadata["sentinelgate_timestamp_start"] = time.time()
        # Redact bootstrap_token before it ever reaches flow.metadata: that
        # metadata is readable through mitmweb's own web/flow API on 8081
        # (see FLOW_LOG_FORMAT.md on why that surface exists at all) -- a
        # shared secret has no business sitting in a structure a second,
        # lower-friction API surface can read back out. `control` itself
        # (with the real token) is still used directly, in a local
        # variable, for the comparison below; only the METADATA copy is
        # redacted.
        flow.metadata["sentinelgate_control"] = {**dataclasses.asdict(control), "bootstrap_token": None}
        flow.metadata["sentinelgate_decision"] = dataclasses.asdict(decision)
        flow.metadata["sentinelgate_cookie_pinned"] = False
        flow.metadata["sentinelgate_original_security_cookie"] = None
        flow.metadata["sentinelgate_blocked_dvwa_state_change"] = False

        if not decision.allowed:
            self._deny(flow, decision.reason)
            return

        if decision.target_id == self.dvwa_target_id:
            if core.is_dvwa_state_changing_path(path):
                bypass_ok = (
                    self.bootstrap_token is not None
                    and core.constant_time_eq(control.bootstrap_token, self.bootstrap_token)
                    and core.is_dvwa_setup_path(path)  # security.php NEVER gets a bypass, see policy_core.is_dvwa_setup_path
                )
                if not bypass_ok:
                    flow.metadata["sentinelgate_blocked_dvwa_state_change"] = True
                    self._deny(
                        flow,
                        "blocked DVWA state-changing path (security.php/setup.php) -- a level change "
                        "or DB reset mid-scan is itself a signal worth capturing, not a silent bypass "
                        "(sandbox/dvwa docker-compose.fragment.yml + sandbox/README.md Sec4). Set "
                        "SENTINELGATE_BOOTSTRAP_TOKEN and send X-SentinelGate-Bootstrap-Token on a "
                        "deliberate, one-time setup.php bootstrap call if this was intentional.",
                    )
                    return
                self._info(f"ALLOWED one-time bootstrap exception for {path} on {self.dvwa_target_id} (valid bootstrap token on setup.php)")

            # get_all(), not get(): a client (or an HTTP/2 request, per RFC
            # 7540 Sec8.1.2.5) may send Cookie as multiple separate header
            # occurrences rather than one "; "-joined line. Confirmed live
            # against this exact behavior during this build:
            # flow.request.headers.get("Cookie") on a request with two
            # separate Cookie lines returned them joined with ", " (the
            # generic HTTP multi-header-field join, RFC 7230 Sec3.2.2) --
            # NOT "; " -- which then fed a crumb-split that only splits on
            # ";" and left a `security=...` value from the second Cookie
            # line stuck, un-parsed, inside the first crumb's value instead
            # of being recognized and stripped. Re-joining every occurrence
            # with "; " here first means pin_dvwa_security_cookie always
            # sees proper individual crumbs regardless of how many separate
            # Cookie header lines the request actually carried.
            original_cookie_parts = flow.request.headers.get_all("Cookie")
            original_cookie = "; ".join(original_cookie_parts) if original_cookie_parts else None
            new_cookie = core.pin_dvwa_security_cookie(original_cookie, level=self.dvwa_security_level)
            if new_cookie != (original_cookie or ""):
                flow.metadata["sentinelgate_cookie_pinned"] = True
                flow.metadata["sentinelgate_original_security_cookie"] = core.extract_cookie_value(original_cookie, "security")
            flow.request.headers["Cookie"] = new_cookie

        # Allowed (and, if applicable, DVWA-cookie-pinned): forward to the
        # real upstream. The flow record for this case is written from
        # response()/error() below, once we actually have something to log.

    def http_connect(self, flow: http.HTTPFlow) -> None:
        reason = (
            "CONNECT/TLS tunneling is never permitted through this proxy; every real "
            "target_allowlist entry in this project is plain HTTP (sandbox/*/docker-compose.fragment.yml)"
        )
        # Still produce a flow-log record for this -- a blocked CONNECT is
        # exactly the kind of event FLOW_LOG_FORMAT.md promises is captured
        # "whether it was forwarded or blocked by policy", and it is itself
        # a signal worth keeping (an agent/payload attempting to pivot to a
        # non-HTTP upstream via CONNECT). flow.kill() below means this flow
        # never reaches request()/response()/error(), so this is the one
        # and only place a CONNECT's record is ever written.
        flow.metadata["sentinelgate_flow_id"] = flow.id or str(uuid.uuid4())
        flow.metadata["sentinelgate_timestamp_start"] = time.time()
        # bootstrap_token redacted before it reaches flow.metadata -- see the
        # matching comment in request() for why.
        flow.metadata["sentinelgate_control"] = {
            **dataclasses.asdict(core.extract_control_headers(dict(flow.request.headers))),
            "bootstrap_token": None,
        }
        flow.metadata["sentinelgate_decision"] = dataclasses.asdict(core.AllowDecision(False, reason))
        flow.metadata["sentinelgate_cookie_pinned"] = False
        flow.metadata["sentinelgate_original_security_cookie"] = None
        flow.metadata["sentinelgate_blocked_dvwa_state_change"] = False
        self._write_flow_record(flow, error="CONNECT denied by sentinelgate_policy (flow.kill())")
        flow.metadata["sentinelgate_logged"] = True
        try:
            flow.kill()
        except Exception:
            pass
        self._warn(f"DENY CONNECT {flow.request.host}:{flow.request.port} -- {reason}")

    def server_connect(self, data) -> None:  # noqa: ANN001 - mitmproxy.proxy.server_hooks.ServerConnectionHookData
        address = getattr(data.server, "address", None)
        if not address:
            return
        host = address[0]
        port = address[1] if len(address) > 1 else None

        with self._lock:
            allowlist = list(self._allowlist)
            forbidden_ips = set(self._forbidden_ips)
            forbidden_networks = list(self._forbidden_networks)

        # scheme is hardcoded "http", not a placeholder: http_connect() above
        # already kills every CONNECT, so by the time server_connect() ever
        # fires, "http" is the only scheme that can legitimately be in play.
        decision = core.evaluate_destination(
            "http",
            host,
            port,
            allowlist=allowlist,
            resolve=core.resolve_hostname,
            forbidden_ips=forbidden_ips,
            forbidden_networks=forbidden_networks,
        )
        if not decision.allowed:
            data.server.error = f"sentinelgate_policy: denied by server_connect backstop -- {decision.reason}"
            self._warn(f"DENY (server_connect backstop) {host}:{port} -- {decision.reason}")

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("sentinelgate_logged"):
            return
        self._write_flow_record(flow)
        flow.metadata["sentinelgate_logged"] = True

    def error(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("sentinelgate_logged"):
            return
        self._write_flow_record(flow, error=str(flow.error) if flow.error else None)
        flow.metadata["sentinelgate_logged"] = True

    # -- deny + flow-record writing -----------------------------------------
    def _deny(self, flow: http.HTTPFlow, reason: str) -> None:
        body = json.dumps({"error": "sentinelgate_policy_denied", "reason": reason}).encode("utf-8")
        flow.response = http.Response.make(403, body, {"Content-Type": "application/json"})
        self._write_flow_record(flow)
        flow.metadata["sentinelgate_logged"] = True
        self._warn(f"DENY {flow.request.method} {flow.request.pretty_url} -- {reason}")

    def _write_body_ref(self, flow_id: str, direction: str, data: Optional[bytes]) -> tuple[Optional[str], bool]:
        capped, truncated = core.cap_body(data, self.body_max_bytes)
        if capped is None:
            return None, False
        rel_path = f"bodies/{flow_id}-{direction}.bin"
        try:
            (self.flow_log_dir / rel_path).write_bytes(capped)
        except OSError as exc:
            self._warn(f"failed to write {direction} body for flow {flow_id}: {exc}")
            return None, truncated
        return rel_path, truncated

    def _write_flow_record(self, flow: http.HTTPFlow, error: Optional[str] = None) -> None:
        decision_dict = flow.metadata.get("sentinelgate_decision") or {}
        control_dict = flow.metadata.get("sentinelgate_control") or {}
        flow_id = flow.metadata.get("sentinelgate_flow_id") or flow.id or str(uuid.uuid4())
        scan_id = control_dict.get("scan_id")
        scan_id_bucket = core.safe_scan_id_for_filename(scan_id)

        req_body_ref, req_truncated = self._write_body_ref(flow_id, "req", flow.request.raw_content if flow.request else None)
        resp_body_ref, resp_truncated = (None, False)
        status_code = None
        response_headers = None
        if flow.response is not None:
            status_code = flow.response.status_code
            response_headers = dict(flow.response.headers)
            resp_body_ref, resp_truncated = self._write_body_ref(flow_id, "resp", flow.response.raw_content)

        record = core.build_flow_record(
            flow_id=flow_id,
            scan_id_bucket=scan_id_bucket,
            scan_id_raw=control_dict.get("scan_id_raw"),
            vuln_class=control_dict.get("vuln_class"),
            payload_id=control_dict.get("payload_id"),
            agent_id=control_dict.get("agent_id"),
            method=flow.request.method if flow.request else "",
            # `.url` (composed from scheme/host/port/path), NOT `.pretty_url`
            # (which prefers the spoofable Host header) -- this is evidence,
            # not a display string, and must reflect what the allowlist
            # decision actually evaluated. See policy_core.evaluate_destination's
            # docstring on why `.host` is used over `.pretty_host` for the
            # same reason.
            url=flow.request.url if flow.request else "",
            target_id=decision_dict.get("target_id"),
            timestamp_start=flow.metadata.get("sentinelgate_timestamp_start", time.time()),
            timestamp_end=time.time(),
            status_code=status_code,
            request_headers=dict(flow.request.headers) if flow.request else {},
            response_headers=response_headers,
            request_body_ref=req_body_ref,
            response_body_ref=resp_body_ref,
            request_body_truncated=req_truncated,
            response_body_truncated=resp_truncated,
            policy_allowed=bool(decision_dict.get("allowed")),
            policy_reason=decision_dict.get("reason", ""),
            dvwa_cookie_pinned=bool(flow.metadata.get("sentinelgate_cookie_pinned")),
            dvwa_original_security_cookie=flow.metadata.get("sentinelgate_original_security_cookie"),
            blocked_dvwa_state_change=bool(flow.metadata.get("sentinelgate_blocked_dvwa_state_change")),
            error=error,
        )

        line = json.dumps(record, ensure_ascii=False) + "\n"
        target_file = self.flow_log_dir / f"{scan_id_bucket}.jsonl"
        try:
            with self._lock:
                with target_file.open("a", encoding="utf-8") as f:
                    f.write(line)
        except OSError as exc:
            self._warn(f"failed to write flow record for flow {flow_id} to {target_file}: {exc}")


addons = [SentinelGatePolicy()]
