"""orchestrator/dom_verification.py -- real headless-browser DOM-execution checks for XSS
findings, wired into a real scan.

THE GAP THIS CLOSES: ``orchestrator.graph.verify_and_aggregate`` has always accepted a
``dom_results_by_class`` parameter, but a real ``POST /scans`` run (``api/main.py`` ->
``orchestrator.graph.run_scan``) never populated it -- ``verifier.playwright_check`` was built
and unit-tested, but nothing in the real scan path ever actually called it.
``verifier.verify.counts_as_confirmation`` requires real DOM evidence (present in
``fired_channels``) for ANY payload template whose ``success_criteria.evidence_types`` includes
``"dom_script_executed"``. Read directly against ``agents/payloads/xss.py`` (not assumed from
any earlier summary): that is actually ALL SIX of that module's XSS templates, not three --
every one of them is built from ``agents.payloads._shared.dom_variable_equals_canary``.
``verifier/verify.py``'s own "3 of 6" figure (its module docstring's CORRECTNESS NOTES) names a
narrower thing: the subset ALSO built with ``also_http_substring=...`` -- the subset with an
alternate, weaker http-matching path that the DOM-evidence rule has to specifically defeat to
avoid a false BLOCK. The other three templates have no http fallback at all, so they were
already unconfirmable without a real DOM check for a more basic reason (``confirmed`` itself is
simply ``False`` without one) -- but all six need, and are covered by, the real wiring below,
driven by each template's own declared ``evidence_types`` at runtime, never a hardcoded by-name
list of "the three". See :func:`_needs_dom_check`.

HOW THE DOM CHECK ACTUALLY FEEDS INTO A CONFIRMED VERDICT (read ``verifier/verify.py`` and
``verifier/canary.py`` directly before assuming this -- it is less obvious than it looks):
``verifier.canary.dom_observation``/``verifier.verify._dom_channel_from_result`` do NOT re-compare
this module's own planted canary against anything. They take the ALREADY-DECIDED boolean from
``PlaywrightCheckResult.status`` (the real ``window_value == expected_canary`` comparison already
happened, once, inside ``verifier.playwright_check.check_dom_script_executed`` at check time) and
combine it with whatever canary ``verifier.verify._verify_one_template`` independently recovers
for that SAME payload_id from the real mitmproxy flow log (the exact same recovery
``http_response``/``filesystem_write`` evidence already depends on for every other vuln class).
Concretely: this module's own freshly-minted, independent canary (see "DESIGN DECISION" below)
never has to be the SAME value the Verifier later recovers for the gate to work correctly --
only ``PlaywrightCheckResult.status`` has to be right, and a canary has to be independently
knowable for that payload_id at all (normally: the real agent's own phase-1 baseline send for
that exact template, captured by mitmproxy). This is a pre-existing property of the whole
Verifier (every evidence channel is gated the same way), not something specific to DOM evidence,
and not something this module can or needs to change.

DESIGN DECISION -- an independent, freshly-planted canary per DOM check, never phase-1's own
(a judgment call, flagged explicitly, not the only valid design): by the time this module runs
(see ``orchestrator.graph``'s own ``_run_dom_checker``, called from ``_verify_and_aggregate_node``
-- the exact LangGraph fan-in point that only executes once every requested vuln class's own
``agents.base.ExploitAgent.run()`` call, phase 1 AND phase 2 both, has fully finished), phase 1's
own canary for a given payload_id is not retained anywhere retrievable
(``agents.base.AgentRunResult``/``HttpCallRecord`` keeps no canary at all -- see
``orchestrator.graph``'s own documented "CANARY-PROVENANCE GAP"), and the one place it could be
recovered from -- the mitmproxy flow log -- is frequently not configured/reachable at all in
this project's own repeatedly-documented environment reality (``api/main.py``'s own
``FLOWS_ROOT_ENV`` comment; ``verifier/verify.py``'s own module docstring), which would make a
"reuse phase 1's canary" design silently inert, and untestable, in exactly the deployment shape
this task needs proven. Instead, this module plants (for a "stored" template) and/or navigates
(for everything else) with its OWN fresh, independent, per-detonation canary -- consistent with
``sandbox/README.md`` Sec5's own canary design rule ("planted by the exploit attempt itself... a
fresh, per-detonation nonce"), which this module's own browser-driven navigation/POST squarely
is: a second, independently real detonation attempt, not a mere read of the first one's already-
collected evidence.

A REAL, EMPIRICALLY-FOUND CORRECTION TO ``agents/payloads/xss.py``'s OWN DOCUMENTED ASSUMPTION
(flagged here, not silently fixed in that file -- it is not this module's own file, and the fix
belongs in the ROUTING table below, not in the payload template itself): that module's
``juiceshop_stored_xss_feedback_nested_tag_evasion`` template describes its own render location
only as "e.g. the landing-page feedback carousel", explicitly unverified. Checked directly
against the real, running ``sentinelgate-juice-shop`` v20.3.0 container in this session (the
``sandbox/README.md`` Sec6 documented ephemeral-probe-container pattern): no "carousel" string
exists anywhere in the served Angular bundle at all -- that example does not match this version.
The real, only place a ``Feedback.comment`` is ever rendered back is the Angular
``administration`` route: the compiled router config contains literally
``{path:'administration',component:Su,canActivate:[cs]}``, and that guard's own compiled body
decodes the session token and requires ``data.role === admin``. This module still routes the
second-phase navigation there (it is the real, architecturally correct sink -- confirmed, not
guessed), but this means that ONE template's DOM check will realistically keep coming back
``not_executed`` (or land on a forbidRoute-redirected page, which should also read as
``not_executed``) for as long as nothing in ``agents/base.py``/this orchestrator ever
establishes an authenticated admin session -- flagged plainly, in this task's final response too,
not silently special-cased or hidden. Adding an admin-login step is a separate feature, out of
this task's own scope (wiring the DOM check itself).

KNOWN, FLAGGED LIMITATION -- flow-log attribution of this module's own traffic: every other
piece of this project's traffic carries ``X-SentinelGate-Scan-Id``/``-Vuln-Class``/``-Payload-Id``/
``-Agent-Id`` control headers (``agents.base.ExploitAgent._control_headers``) so
``telemetry/mitmproxy/addons/policy_core.py`` can attribute a flow to the right scan in its own
log. ``verifier.playwright_check.check_dom_script_executed`` offers no header-injection hook at
all on its real (non-``browser_launcher``) Playwright path (read directly, not assumed) -- so
this module's own browser-driven GET/navigation traffic is NOT attributable to this scan in the
flow log (it will land in ``policy_core.py``'s own ``"_unscoped"`` bucket). This does NOT affect
the DOM evidence itself (the one piece of information this module hands back --
``PlaywrightCheckResult.status`` -- never depends on flow-log attribution at all; see "HOW THE
DOM CHECK ACTUALLY FEEDS..." above) and does NOT get the traffic blocked (confirmed directly
against ``policy_core.py``: allow/deny is resolved purely from allowlist/IP matching, never from
control-header presence). It only means this module's OWN plant/navigation requests will never
show up under THIS scan's own ``<scan_id>.jsonl`` coverage view. This module's OWN, separate
plant step (``_plant_stored_payload``, built on plain ``httpx``, not Playwright) DOES carry the
real control headers, since that request is built directly by this module and not handed off to
``verifier.playwright_check`` at all.
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Mapping, Optional, Sequence
from urllib.parse import urlencode

import httpx

from agents.base import HEADER_AGENT_ID, HEADER_PAYLOAD_ID, HEADER_SCAN_ID, HEADER_VULN_CLASS, TargetConfig
from agents.payloads import PayloadTemplate, generate_canary, get_payloads_for_target, render_payload
from verifier.canary import DEFAULT_XSS_DOM_MARKER
from verifier.playwright_check import PlaywrightCheckResult, STATUS_UNAVAILABLE, check_dom_script_executed

logger = logging.getLogger("sentinelgate.orchestrator.dom_verification")

#: agents/payloads/xss.py's module docstring: the uniform global DOM marker every XSS template
#: in this library sets -- imported from verifier.canary (the Verifier's own canonical default
#: for the SAME marker, verifier/canary.py:DEFAULT_XSS_DOM_MARKER="__sentinelgate_xss__") rather
#: than re-declared as a second literal here, so the two can never silently drift apart.
XSS_DOM_MARKER = DEFAULT_XSS_DOM_MARKER

#: agents/payloads/xss.py's own PayloadTemplate.technique value for a payload that must be
#: planted now and checked at a DIFFERENT url later (as opposed to a template whose rendered
#: GET request IS the detonation, directly navigable).
_STORED_TECHNIQUE = "stored"

#: Per-(template name) second-navigation path for a "stored" XSS template: where the planted
#: payload LATER renders, which is never the same url as the original plant. See this module's
#: docstring for exactly how each of these two was determined (one confirmed from the template's
#: own already-reviewed notes, one empirically re-checked against the real, running v20.3.0
#: container and found to disagree with that template's own documented example). Keyed by
#: PayloadTemplate.name -- this library's own stable identity -- never derived generically: a
#: stored template's real render location is architectural knowledge about the specific target
#: application, not something derivable from the template's own declared fields.
STORED_XSS_RENDER_PATH: dict[str, str] = {
    "dvwa_stored_xss_guestbook": "/vulnerabilities/xss_s/",
    "juiceshop_stored_xss_feedback_nested_tag_evasion": "/#/administration",
}

DEFAULT_PLANT_TIMEOUT_S = 30.0
DEFAULT_NAV_TIMEOUT_MS = 10_000
DEFAULT_WAIT_AFTER_LOAD_MS = 750

#: This module's own, independent plant traffic needs a stable agent_id distinct from
#: "<vuln_class>-static-agent" (agents.base.ExploitAgent.run()'s own default) so a real flow log
#: can tell the two apart -- see module docstring's "KNOWN, FLAGGED LIMITATION".
DOM_CHECK_AGENT_ID = "xss-dom-verifier"


def _needs_dom_check(template: PayloadTemplate) -> bool:
    """Whether a real DOM check is worth running for this template at all -- driven by the
    template's own declared ``success_criteria.evidence_types``, never a hardcoded by-name list
    (see module docstring for why "3 of 6" is not the same question).
    """
    return "dom_script_executed" in template.success_criteria.evidence_types


def _build_navigation_url(base_url: str, path: str, query_params: Mapping[str, str]) -> str:
    """``base_url + path [+ '?' + urlencoded(query_params)]`` -- deliberately plain string
    concatenation, NOT httpx's own URL/query building. Confirmed directly (not guessed): an
    httpx ``Client.request(url=..., params=...)`` call merges ``params`` into the URL's query
    component in RFC 3986 order (``scheme://host/path?query#fragment``), which would silently
    relocate an appended query string to BEFORE a literal ``#`` already present in ``path``
    (producing ``.../?q=x#/search`` instead of ``.../#/search?q=x``) -- this is irrelevant to the
    real agent traffic (``agents.base._send_payload_template`` never sends this exact template
    through a browser at all), but would be exactly wrong here: Juice Shop's "DOM XSS" templates'
    own ``path_pattern`` already embeds the ``#`` (agents/payloads/xss.py's module docstring --
    Angular's HashLocationStrategy parses the query string INSIDE the fragment itself,
    client-side, and a browser never sends anything after ``#`` to the server at all). Plain
    concatenation preserves exactly the fragment-then-query ordering every template in this
    library's own ``path_pattern``/``query_params_template`` pair already assumes a browser --
    never an HTTP client -- will navigate to.
    """
    url = f"{base_url}{path}"
    if query_params:
        url = f"{url}?{urlencode(dict(query_params))}"
    return url


def _control_headers(scan_id: str, payload_id: str) -> dict[str, str]:
    return {
        HEADER_SCAN_ID: scan_id,
        HEADER_VULN_CLASS: "xss",
        HEADER_PAYLOAD_ID: payload_id,
        HEADER_AGENT_ID: DOM_CHECK_AGENT_ID,
    }


def _default_http_client_factory(target: TargetConfig, timeout_s: float = DEFAULT_PLANT_TIMEOUT_S) -> httpx.Client:
    """Matches agents.base.ExploitAgent._default_http_client_factory's own real shape (confirmed
    directly against that function, not guessed) -- same proxy convention, same
    no-auto-redirect posture (POLICY.md Sec3.3: every hop must be independently re-checkable by
    the proxy, never silently chased client-side). ``timeout_s`` is a second, defaulted
    parameter (agents.base's own version hardcodes 30.0) purely so :func:`check_xss_dom_findings`
    can tune it per call (e.g. a short, deterministic timeout in a test against a genuinely
    unreachable address) while every injected ``http_client_factory`` replacement still only
    needs to match the single-argument ``Callable[[TargetConfig], httpx.Client]`` shape."""
    return httpx.Client(proxy=target.proxy_url, timeout=timeout_s, follow_redirects=False)


def _plant_stored_payload(
    target: TargetConfig,
    template: PayloadTemplate,
    canary: str,
    scan_id: str,
    *,
    http_client_factory: Callable[[TargetConfig], httpx.Client],
) -> bool:
    """Deliver (POST) a "stored" XSS template's own rendered request, through the SAME proxy
    every other piece of this project's traffic uses (``target.proxy_url``). This module's OWN
    plant, independent of phase 1's (see module docstring's "DESIGN DECISION"). Returns
    ``False`` (logged, never raises) on any delivery problem; a failed plant simply means the
    later DOM-execution check will correctly, honestly come back ``not_executed`` -- never a
    false positive.
    """
    rendered = render_payload(template, canary)
    url = f"{target.base_url}{rendered.path}"
    kwargs: dict[str, Any] = {}
    headers: dict[str, str] = {**rendered.headers, **_control_headers(scan_id, template.name)}
    if rendered.form_fields:
        kwargs["data"] = dict(rendered.form_fields)
    elif rendered.body is not None:
        body = rendered.body
        kwargs["content"] = body.encode("utf-8") if isinstance(body, str) else body
        if rendered.content_type:
            headers["Content-Type"] = rendered.content_type
    kwargs["headers"] = headers

    try:
        with http_client_factory(target) as client:
            response = client.request(rendered.method, url, **kwargs)
        if response.status_code >= 500:
            logger.warning(
                "dom_verification: planting stored XSS template %s got a server error (%s) -- "
                "treating as not planted", template.name, response.status_code,
            )
            return False
        return True
    except httpx.HTTPError as exc:
        logger.warning("dom_verification: planting stored XSS template %s failed: %s", template.name, exc)
        return False


def _check_one_template(
    target: TargetConfig,
    template: PayloadTemplate,
    scan_id: str,
    *,
    nav_timeout_ms: int,
    wait_after_load_ms: int,
    canary_factory: Callable[[], str],
    http_client_factory: Callable[[TargetConfig], httpx.Client],
    browser_launcher: Optional[Callable[[], tuple[Any, Any]]],
) -> PlaywrightCheckResult:
    canary = canary_factory()

    if template.technique == _STORED_TECHNIQUE:
        render_path = STORED_XSS_RENDER_PATH.get(template.name)
        if render_path is None:
            logger.error(
                "dom_verification: stored XSS template %s has no configured second-phase render "
                "path -- this is a real gap in THIS module's own STORED_XSS_RENDER_PATH table, "
                "not in the template itself; skipping its DOM check rather than guessing one",
                template.name,
            )
            return PlaywrightCheckResult(
                STATUS_UNAVAILABLE, detail=f"no known render path configured for stored template {template.name!r}",
            )
        if not _plant_stored_payload(target, template, canary, scan_id, http_client_factory=http_client_factory):
            return PlaywrightCheckResult(
                STATUS_UNAVAILABLE, detail="planting the stored payload failed before any DOM check could run",
            )
        url = f"{target.base_url}{render_path}"
    else:
        rendered = render_payload(template, canary)
        url = _build_navigation_url(target.base_url, rendered.path, rendered.query_params)

    return check_dom_script_executed(
        url, XSS_DOM_MARKER, canary,
        timeout_ms=nav_timeout_ms, wait_after_load_ms=wait_after_load_ms,
        proxy_url=target.proxy_url, browser_launcher=browser_launcher,
    )


def check_xss_dom_findings(
    target: TargetConfig,
    scan_id: str,
    *,
    nav_timeout_ms: int = DEFAULT_NAV_TIMEOUT_MS,
    wait_after_load_ms: int = DEFAULT_WAIT_AFTER_LOAD_MS,
    plant_timeout_s: float = DEFAULT_PLANT_TIMEOUT_S,
    canary_factory: Callable[[], str] = generate_canary,
    http_client_factory: Optional[Callable[[TargetConfig], httpx.Client]] = None,
    browser_launcher: Optional[Callable[[], tuple[Any, Any]]] = None,
) -> dict[str, PlaywrightCheckResult]:
    """Real DOM-execution check for every XSS payload template applicable to ``target`` whose
    ``success_criteria`` declares ``dom_script_executed`` -- see module docstring. Returns
    ``{payload_id: PlaywrightCheckResult}``, the exact shape
    ``orchestrator.graph.verify_and_aggregate``'s own ``dom_results_by_class["xss"]`` needs.

    ``canary_factory``/``http_client_factory``/``browser_launcher`` are injection seams for
    tests (matching this project's own established DI conventions --
    ``agents.base.ExploitAgent``'s own constructor, ``verifier.playwright_check.
    check_dom_script_executed``'s own ``browser_launcher``) -- production callers never need to
    pass any of them.

    Never raises: ``verifier.playwright_check.check_dom_script_executed``'s own never-raise,
    degrade-to-``"unavailable"`` contract is this function's contract too, independently per
    template -- one template's own Playwright/network failure must never cost every sibling
    template its own, independent result.
    """
    resolved_http_client_factory = http_client_factory or (
        lambda t: _default_http_client_factory(t, plant_timeout_s)
    )
    results: dict[str, PlaywrightCheckResult] = {}
    templates = [t for t in get_payloads_for_target("xss", target.target_id) if _needs_dom_check(t)]
    for template in templates:
        try:
            results[template.name] = _check_one_template(
                target, template, scan_id,
                nav_timeout_ms=nav_timeout_ms, wait_after_load_ms=wait_after_load_ms,
                canary_factory=canary_factory, http_client_factory=resolved_http_client_factory,
                browser_launcher=browser_launcher,
            )
        except Exception as exc:  # noqa: BLE001 -- one template's own bug must never lose every sibling's result
            logger.exception("dom_verification: unexpected error checking template %s", template.name)
            results[template.name] = PlaywrightCheckResult(STATUS_UNAVAILABLE, detail=f"unexpected error: {exc}")
    return results


def dom_checker_for_scan(
    target: TargetConfig, vuln_classes: Sequence[str], scan_id: str,
) -> dict[str, Mapping[str, PlaywrightCheckResult]]:
    """The exact ``dom_checker`` callable shape ``orchestrator.graph.run_scan``/
    ``ScanGraphState["dom_checker"]`` expects: ``(target, vuln_classes, scan_id) ->
    {vuln_class: {payload_id: PlaywrightCheckResult}}``.

    Only ever does real work for ``"xss"`` -- every other vuln class has no DOM-evidence-
    requiring template at all (confirmed directly against ``agents/payloads/_shared.py``:
    ``dom_variable_equals_canary`` is the only reusable ``SuccessCriteria`` factory that ever
    adds ``"dom_script_executed"``, and only ``agents/payloads/xss.py`` ever calls it), so this
    is a plain, cheap no-op -- no Playwright import even touched -- whenever ``"xss"`` was not
    actually requested for this scan.
    """
    if "xss" not in vuln_classes:
        return {}
    return {"xss": check_xss_dom_findings(target, scan_id)}
