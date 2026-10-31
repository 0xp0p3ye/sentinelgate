"""Regression test for docker-compose.yml's mitmproxy `/flows` mount.

Ground truth this protects, read in full before trusting a summary of it:
  - docker-compose.yml's `mitmproxy` service `volumes:` entry and its own comment block (why
    this is a host BIND mount, not the named volume it used to be)
  - telemetry/mitmproxy/Dockerfile's `ENV SENTINELGATE_FLOW_LOG_DIR=/flows` (the addon's actual
    write directory -- telemetry/mitmproxy/addons/sentinelgate_policy.py reads this env var,
    defaulting to ``/flows`` when unset)
  - api/main.py's `FLOWS_ROOT_ENV = "SENTINELGATE_FLOWS_ROOT"` / `app.state.flows_root` (the
    host-native orchestrator's side of this same contract)

Why this test exists: a host-native orchestrator (api/main.py, cli.py, orchestrator/graph.py)
can only ever read mitmproxy's flow-log JSONL if (a) the container's `/flows` is mounted from a
real, fixed HOST path rather than a Docker-managed named volume (whose storage lives inside the
Docker VM, invisible to a host-native process), and (b) the mitmproxy addon writes to that exact
same in-container path, not some other directory the compose file doesn't actually mount. This
was empirically broken before this test was added -- `docker-compose.yml` defined
`mitmproxy-flows` as a plain named volume with no host bind-mount path, so every real scan's
non-confirmed findings degraded to `inconclusive_reason=telemetry_failure` even when mitmproxy
genuinely logged everything correctly inside its own container (confirmed directly against
`orchestrator.graph._load_flow_records(flows_root=None, ...)` returning
`telemetry_reachable=False`, which is exactly what a named-volume-only mount leaves a host-native
orchestrator with, since it has no path to pass as `flows_root` at all).

This test is a static config check only (no Docker daemon needed, no network access) -- it
parses the real YAML/Dockerfile text directly, not a hand-copied string literal, so it cannot
silently drift from either file without failing. The actual live bring-up + proxied-HTTP-request
proof (a real JSONL line landing at the real host path, a real deny-path 403, and
`orchestrator.graph._load_flow_records` reporting `telemetry_reachable=True` with real records
against the real host path) was performed manually against the real stack during this task and
is not re-run here -- that needs a running Docker daemon and the built image, neither available
to a bare `pytest -q` run. This matches the pattern this project's other `*_test.py`/`test_*.py`
files already follow for the same reason (not a documented project-wide policy -- no file in this
repo was found stating one in so many words; an inference from precedent, not a citation):
db/tests/test_repository.py and dashboard/tests/test_api.py both degrade gracefully rather than
require a live Postgres.

Run: python3 -m pytest tests/integration/test_docker_compose_flows_mount.py -v
"""
from __future__ import annotations

import pathlib
from typing import Any

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"
DOCKERFILE = REPO_ROOT / "telemetry" / "mitmproxy" / "Dockerfile"
GITIGNORE = REPO_ROOT / ".gitignore"

FLOWS_CONTAINER_PATH = "/flows"


def _load_compose() -> dict[str, Any]:
    # Plain yaml.safe_load, deliberately NOT resolving the `include:` directive -- the
    # mitmproxy service and the volume this test cares about are both defined directly in this
    # root file, never in sandbox/*/docker-compose.fragment.yml.
    return yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))


def _mitmproxy_service(compose: dict[str, Any]) -> dict[str, Any]:
    service = compose["services"]["mitmproxy"]
    assert isinstance(service, dict), "services.mitmproxy must be a mapping"
    return service


def _parse_volume_entry(entry: Any) -> tuple[str, str]:
    """Return (source, target) for one `volumes:` list entry, short OR long Compose syntax."""
    if isinstance(entry, str):
        # Short syntax: "SRC:DST" or "SRC:DST:MODE". A bare name with no "/" or leading "."
        # (e.g. "qdrant-data:/qdrant/storage") refers to a top-level named volume; a source
        # starting with "." or "/" is a host bind mount -- this is Compose's own disambiguation
        # rule, not a convention invented by this test.
        parts = entry.split(":")
        assert len(parts) >= 2, f"short-syntax volume entry missing ':' -- {entry!r}"
        return parts[0], parts[1]
    if isinstance(entry, dict):
        return entry.get("source", ""), entry.get("target", "")
    raise AssertionError(f"unrecognized volumes: entry shape: {entry!r}")


def test_mitmproxy_flows_is_a_host_bind_mount_not_a_named_volume() -> None:
    compose = _load_compose()
    service = _mitmproxy_service(compose)
    volumes = service.get("volumes") or []
    assert volumes, "mitmproxy service defines no volumes at all -- /flows mount is missing"

    flows_entries = [
        _parse_volume_entry(entry) for entry in volumes if _parse_volume_entry(entry)[1] == FLOWS_CONTAINER_PATH
    ]
    assert len(flows_entries) == 1, (
        f"expected exactly one volumes: entry targeting {FLOWS_CONTAINER_PATH!r}, "
        f"found {len(flows_entries)} in {volumes!r}"
    )
    source, target = flows_entries[0]
    assert target == FLOWS_CONTAINER_PATH

    # A bind-mount source is a path (leading "." or "/"), never a bare named-volume token.
    assert source.startswith("./") or source.startswith("/"), (
        f"/flows source {source!r} does not look like a host path -- if this is intentionally "
        f"a named volume again, a host-native orchestrator (api/main.py's SENTINELGATE_FLOWS_ROOT, "
        f"orchestrator.graph.run_scan's flows_root) can no longer read it directly, which is the "
        f"exact regression this test exists to catch"
    )

    top_level_volumes = compose.get("volumes") or {}
    assert "mitmproxy-flows" not in top_level_volumes, (
        "the old 'mitmproxy-flows' named-volume definition is still declared at top level -- "
        "remove it now that /flows is a bind mount, so nothing could silently reference it again"
    )


def test_flows_bind_source_is_gitignored() -> None:
    compose = _load_compose()
    service = _mitmproxy_service(compose)
    source, _target = next(
        _parse_volume_entry(e) for e in service["volumes"] if _parse_volume_entry(e)[1] == FLOWS_CONTAINER_PATH
    )
    # e.g. "./.sentinelgate/flows" -> leading path component ".sentinelgate"
    leading_component = pathlib.PurePosixPath(source).parts[1] if source.startswith("./") else pathlib.PurePosixPath(source).parts[0]

    gitignore_text = GITIGNORE.read_text(encoding="utf-8")
    assert leading_component in gitignore_text, (
        f"docker-compose.yml bind-mounts real flow-log/body data under {source!r}, but "
        f"{leading_component!r} is not mentioned in .gitignore -- this would let real captured "
        f"HTTP traffic from the sandbox targets get committed"
    )


def test_addon_flow_log_dir_default_matches_the_mounted_target() -> None:
    """The addon's configured write directory (Dockerfile's SENTINELGATE_FLOW_LOG_DIR default)
    must equal the exact path docker-compose.yml mounts -- otherwise mitmproxy would be happily
    writing JSONL to a path nothing on the host can ever see, the original bug this whole fix
    addresses (confirmed live: writing to a path other than the mount target is silent -- the
    addon's own mkdir()/open() calls succeed either way, since both paths exist inside the
    container's filesystem; only a host-side reader would ever notice the mismatch, and only by
    finding nothing there).
    """
    compose = _load_compose()
    service = _mitmproxy_service(compose)
    source, target = next(
        _parse_volume_entry(e) for e in service["volumes"] if _parse_volume_entry(e)[1] == FLOWS_CONTAINER_PATH
    )
    assert target == FLOWS_CONTAINER_PATH

    dockerfile_text = DOCKERFILE.read_text(encoding="utf-8")
    assert f"SENTINELGATE_FLOW_LOG_DIR={FLOWS_CONTAINER_PATH}" in dockerfile_text, (
        f"telemetry/mitmproxy/Dockerfile no longer sets SENTINELGATE_FLOW_LOG_DIR={FLOWS_CONTAINER_PATH!r} "
        f"as the addon's default write directory -- it must keep matching docker-compose.yml's "
        f"mitmproxy /flows mount target ({target!r}) exactly, or flow records will be written "
        f"somewhere this bind mount never sees"
    )

    # If docker-compose.yml's own `environment:` block for this service ever sets
    # SENTINELGATE_FLOW_LOG_DIR directly (it does not today), it must agree with the mount
    # target too -- an explicit override that disagreed with the bind mount would silently
    # reintroduce exactly this bug even with the Dockerfile default still correct.
    env = service.get("environment") or {}
    if "SENTINELGATE_FLOW_LOG_DIR" in env:
        assert env["SENTINELGATE_FLOW_LOG_DIR"] == target
