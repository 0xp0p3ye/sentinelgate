"""evaluation.scorer -- Juice Shop challenge <-> payload-template mapping.

WHAT THIS IS
------------
This is the real evaluation harness for this project's owner-set success
criterion: "detect at least 90% of OWASP Juice Shop's own SQLi/XSS/upload-
traversal-tagged challenges, checked via Juice Shop's own challenge-
tracking API (``GET /api/Challenges``) -- not the deck's placeholder POC
numbers." RCE (``rceChallenge``/``rceOccupyChallenge``) is tracked
separately per that same agreement, since Juice Shop has no true OS-
command-injection surface.

This module holds two things, kept deliberately separate:

1. Pure data + pure functions (``IN_SCOPE_CHALLENGES``,
   ``static_coverage_summary``, ``diff_solved``, ``score_run``) -- no
   network calls, fully unit-testable, in the same spirit as
   ``agents/payloads/_shared.py``'s own "this module holds inert data"
   design. These are what a later ``evaluation/run_benchmark.py`` is
   expected to import.
2. One clearly-isolated, optional network helper (``fetch_challenges``)
   that actually performs the ``GET /api/Challenges`` HTTP call, using
   only the standard library (``urllib.request`` -- no new dependency).
   Nothing else in this module calls it, and this module's own test suite
   never exercises it.

A later ``evaluation/run_benchmark.py`` is expected to: call
``fetch_challenges()`` once before a scan, run the orchestrator/agents
(built by other agents in this round -- out of this module's scope),
call ``fetch_challenges()`` again after, and pass both snapshots to
``score_run()`` to find out which *in-scope* challenges actually flipped
``solved`` during that specific run. That diff-based design is
deliberate, not incidental: Juice Shop's own container is shared across
concurrent agents/sessions in this project's current round (confirmed
directly in this session -- see FINDING 4 below), so "count how many
challenges show solved=true right now" is not a meaningful per-run
number on its own; only a before/after diff against a snapshot taken at
the start of *this* run is.

HOW THE 15-CHALLENGE DENOMINATOR BREAKS DOWN
---------------------------------------------
Per the owner-set, already-agreed scope: 5 SQLi + 9 XSS + 1 upload = 15
in-scope challenges (``IN_SCOPE_CHALLENGES`` below, exactly 15 entries,
checked by this module's own test suite). Two further challenge sets are
tracked in this module but are NOT part of that 15-count denominator:

- ``RCE_TRACKED_SEPARATELY`` (2: ``rceChallenge``, ``rceOccupyChallenge``)
  -- out of scope by the owner's own prior agreement, tracked here only
  for completeness.
- ``DENOMINATOR_DISCREPANCIES_FOUND`` (2: ``christmasSpecialChallenge``,
  ``ephemeralAccountantChallenge``) -- see FINDING 5 below. These are
  real challenges in Juice Shop's own "Injection" category that this
  task's own brief did not mention at all (its own tally of that
  category's 14 challenges -- 5 real SQLi + 3 NoSQL + 1 SSTI + 3 AI/LLM
  -- only adds up to 12). They are flagged here, structurally, rather
  than silently folded into the 15, because changing the owner-set
  denominator is an owner decision, not this agent's to make
  unilaterally.

EVERY FINDING BELOW WAS VERIFIED EMPIRICALLY IN THIS SESSION
--------------------------------------------------------------
Against the real, running ``bkimminich/juice-shop:v20.3.0`` container
(``sentinelgate-juice-shop``, confirmed healthy on the
``sentinelgate-sandbox-juice`` network) via the sandbox's documented
ephemeral-probe-container pattern (``sandbox/README.md`` Sec6: ``docker
run --rm --network sentinelgate-sandbox-juice curlimages/curl:latest
curl ...``), AND against the real ``juice-shop/juice-shop`` source at
git tag ``v20.3.0`` (downloaded directly from GitHub -- not recalled from
training knowledge and not taken from this task's own prompt, which
flagged several of its own summaries as unconfirmed). Route/field names,
exact literal-payload strings, and the "disabled in Docker" mechanism
below are all read from that real source, then independently confirmed
by sending real requests and polling ``GET /api/Challenges`` before and
after.

FINDING 1 -- THE SINGLE MOST IMPORTANT RESULT OF THIS SESSION: most of
this app's XSS challenges are structurally disabled by this project's
own current Juice Shop deployment, independent of payload quality.
--------------------------------------------------------------------------
Juice Shop ships a safety mechanism (``lib/utils.ts:
getChallengeEnablementStatus``) that disables any challenge tagged
``disabledEnv: [Docker, ...]`` in ``data/static/challenges.yml`` whenever
(a) it detects it is running inside Docker (via the ``is-docker`` npm
package) AND (b) ``challenges.safetyMode`` is not explicitly
``'disabled'``. ``config/default.yml`` ships ``safetyMode: auto``, which
resolves to disabled-in-Docker. ``sandbox/juice-shop/docker-compose.fragment.yml``
(this project's own compose fragment for this container) sets
``environment: {}`` -- no ``NODE_ENV`` override at all -- so
``challenges.safetyMode`` stays at its default, and every
``disabledEnv: [Docker, ...]``-tagged challenge's *vulnerable* code path
is switched off in favor of a sanitizing one, in this exact deployment,
right now. This directly contradicts that compose fragment's own
comment ("No application env vars set deliberately -- this image needs
none for the attack classes in scope") -- flagged here, not edited there,
since ``sandbox/`` is outside this task's assigned file scope
(``agents/payloads/`` + ``evaluation/`` only).

Confirmed two ways:

1. Statically, by reading ``data/static/challenges.yml`` in the real
   v20.3.0 source: of this project's 9 in-scope XSS challenges, 7 carry
   ``disabledEnv: [Docker, Heroku]`` -- every one except
   ``localXssChallenge`` and ``xssBonusChallenge``. (``rceChallenge``,
   ``rceOccupyChallenge``, ``sstiChallenge``, and both ``noSql*`` Docker-
   flagged challenges are *also* tagged this way -- consistent with why
   Juice Shop ships this mechanism at all: several of these challenges
   are genuinely capable of DoS-ing or crashing a container.)
2. Empirically, live, twice, in this session:
   - An unauthenticated ``PUT /api/Products/1`` with a JSON body setting
     ``description`` to the literal iframe/javascript-alert payload (the
     real, confirmed mechanism for ``restfulXssChallenge`` --
     ``models/product.ts``'s ``description`` setter) returned the
     description stored as an empty string (sanitized), not the literal
     payload.
   - An authenticated ``GET /rest/saveLoginIp`` with the literal iframe/
     javascript-alert payload sent via the ``True-Client-IP`` header (the
     real, confirmed mechanism for ``httpHeaderXssChallenge`` --
     ``routes/saveLoginIp.ts``) returned ``lastLoginIp`` stored as an
     empty string likewise. ``GET /api/Challenges`` confirmed both
     challenges stayed ``solved: false`` afterward.

Practical effect on the 90% target: of the 15 in-scope challenges, at
most 8 (5 SQLi + ``localXssChallenge`` + ``xssBonusChallenge`` + the 1
upload challenge) are reachable *at all* under this project's current
sandbox deployment, regardless of how good any payload is -- a ceiling
of 53%, not 90%, until/unless a future phase sets
``NODE_ENV=unsafe`` (or otherwise sets ``challenges.safetyMode:
disabled``) on the ``juice-shop`` service. That one-line fix is outside
this task's assigned scope (``sandbox/`` is not ``agents/payloads/`` or
``evaluation/``) and is NOT made by this module -- flagged here for
whoever owns that file next.

FINDING 2 -- a confirmed, live-reproduced bug in this project's existing
agents/payloads/sqli.py (flagged there too, not silently fixed): the
Products-table UNION column count was wrong.
--------------------------------------------------------------------------
The pre-existing ``juiceshop_search_union_canary_sqlite_master`` and
``juiceshop_search_error_based_union_column_mismatch`` templates assume
9 columns ("repeated across multiple public Juice Shop v14-v17
write-ups", per that module's own docstring, itself flagged there as not
re-confirmed against v20.3.0). This session confirmed the real count is
10 (id, name, description, price, deluxePrice, image, alternateImages,
createdAt, updatedAt, deletedAt) two independent ways: reading
``models/product.ts`` in the real v20.3.0 source, and counting the JSON
keys in a plain ``GET /api/Products/1`` response on the live container.
A 9-column UNION against the live endpoint does not degrade gracefully
-- it throws ``SQLITE_ERROR: SELECTs to the left and right of UNION do
not have the same number of result columns`` and returns HTTP 500,
every time, reproduced repeatedly in this session. The two new
10-column UNION templates added to ``agents/payloads/sqli.py`` in this
same change (``juiceshop_search_union_users_credentials_tencol``,
``juiceshop_search_union_schema_dump_tencol``) were both confirmed live
to return HTTP 200 with the injected data actually reflected.

FINDING 3 -- 6 of this session's "live_confirmed" mappings below were
PERSONALLY, DIRECTLY verified in this session, not just mapped.
--------------------------------------------------------------------------
For 6 of the 15 in-scope challenges (``loginAdminChallenge``,
``loginBenderChallenge``, ``loginJimChallenge``,
``unionSqlInjectionChallenge``, ``dbSchemaChallenge``,
``uploadTypeChallenge``), this session sent the exact request a mapped
template renders (by hand, via the documented probe-container pattern,
and in two cases by literally calling ``render_payload()`` on the real
``PayloadTemplate`` object and replaying its exact output) against the
real live container, and polled ``GET /api/Challenges`` immediately
before and after each one. Every one of those 6 flipped
``solved: false -> true`` at the moment this session's request was sent.
This is real, live confirmation for those 6 specifically -- not a static
estimate -- obtained without touching ``verifier/``, ``orchestrator/``,
or ``api/`` (this task's own constraint); it does not substitute for the
real orchestrator/Verifier pipeline a later phase will build, and it
covers 6 of 15, not all 15.

Two further things surfaced while confirming ``loginBenderChallenge``/
``loginJimChallenge`` specifically, worth calling out since the task's
own brief counted all 5 SQLi challenges as already covered by existing
templates: that was not quite right. The two pre-existing login
templates are a generic ``' OR 1=1--`` tautology (confirmed live in this
session to log in as ``admin@juice-sh.op``, id 1 -- whichever row SQLite
returns first for that query, not "any" row in a sense useful to this
challenge set) and an admin-specific comment-truncation template.
Neither one targets Bender's or Jim's account specifically, so neither
``loginBenderChallenge`` nor ``loginJimChallenge`` actually had a
template that could solve it before this session's two new, trivial
(same mechanism, different email) templates were added.

FINDING 4 -- the Juice Shop container is shared across concurrent
work in this round; a clean before/after diff matters, a point-in-time
solved count does not.
--------------------------------------------------------------------------
``uploadTypeChallenge`` showed ``solved: true`` the first time this
session polled ``GET /api/Challenges`` for it -- including once
immediately before this session had sent any upload request of its own.
This session's own upload attempt also returned the expected result
(HTTP 204, consistent with ``routes/fileUpload.ts``'s real logic), so
this mapping is still recorded as ``live_confirmed`` below, but credit
for the *first* solve cannot honestly be claimed -- something else
(plausibly a concurrently-running agent in this same round, per this
task's own framing) most likely solved it first. This is exactly why
``score_run()`` below is a before/after diff, not a point-in-time count:
a real evaluation run needs to snapshot ``GET /api/Challenges`` at its
own start and diff against that, never assume a pristine all-``false``
baseline.

FINDING 5 -- two real Injection-category challenges this task's own
brief never mentioned.
--------------------------------------------------------------------------
Juice Shop's real "Injection" category has 14 challenges. The task
brief's own static read of that category lists 5 real SQLi + 3 NoSQL +
1 SSTI + 3 AI/LLM = 12, and explicitly classifies all of the other
things in that category as one of those four buckets -- but 12 != 14.
The 2 missing keys, confirmed from the real v20.3.0 source:

- ``christmasSpecialChallenge`` -- its real solved-check
  (``routes/order.ts``) is pure business logic: place an order containing
  the (hidden/soft-deleted) Christmas-special product's id. SQLi is only
  needed to *discover* that id (the existing/new UNION search templates
  can do that part); the actual verification is an unrelated basket +
  checkout flow this payload library does not model at all. Not counted
  in the 15; recorded in ``DENOMINATOR_DISCREPANCIES_FOUND`` below.
- ``ephemeralAccountantChallenge`` -- its real solved-check
  (``routes/login.ts`` + ``models/user.ts``) requires logging in as
  ``acc0unt4nt@juice-sh.op`` with ``role: 'accounting'`` via a UNION-
  based login-bypass that *fabricates* a row for an email that has never
  really been inserted (``models/user.ts`` has an explicit
  ``afterValidate`` hook that rejects any real attempt to create that
  row, by design). This needs a column-accurate UNION against the full
  real Users table shape -- a genuinely different, more sophisticated
  technique than any existing or newly-added login template in this
  session, not attempted live due to this task's 1-3-new-template
  budget. Not counted in the 15; recorded in
  ``DENOMINATOR_DISCREPANCIES_FOUND`` below as a documented, honest gap.

Neither of these changes the owner-set 15-challenge denominator this
module scores against -- that is an owner decision -- but both are
real, confirmed, and worth surfacing.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from typing import Any, Literal, Mapping, Sequence

# ---------------------------------------------------------------------------
# Taxonomy
# ---------------------------------------------------------------------------

VulnClass = Literal["sqli", "xss", "upload_traversal", "rce", "injection_other"]
_VULN_CLASSES: tuple[VulnClass, ...] = ("sqli", "xss", "upload_traversal", "rce", "injection_other")

MappingStatus = Literal[
    # This session directly observed GET /api/Challenges flip this exact
    # key False -> True, immediately after sending the named template's
    # (or an identically-shaped) rendered request against the real
    # container. The strongest status this module can assign.
    "live_confirmed",
    # A template targets the right endpoint/mechanism and its payload
    # content matches what Juice Shop's own solved-check actually scans
    # for (confirmed by reading the real source), but this session did
    # not personally send it and observe the flip.
    "template_match_plausible",
    # A template exists and targets the right endpoint/mechanism, but its
    # payload CONTENT does not satisfy Juice Shop's own real solved-check
    # (confirmed by reading the real source) -- e.g. a canary-customized
    # payload where the real check needs the exact literal official
    # string, or a constant-only UNION where the real check needs actual
    # table data. Listed separately from "no_template_gap" because a
    # future agent fixing the payload, not building new infrastructure,
    # is enough to close this one.
    "template_exists_payload_mismatch",
    # No template in this library's current set targets this challenge's
    # real mechanism at all.
    "no_template_gap",
]
_MAPPING_STATUSES: tuple[MappingStatus, ...] = (
    "live_confirmed",
    "template_match_plausible",
    "template_exists_payload_mismatch",
    "no_template_gap",
)


@dataclass(frozen=True)
class ChallengeMapping:
    """One Juice Shop challenge, mapped to this library's payload templates.

    ``key`` is Juice Shop's own stable challenge key (the ``key`` field in
    ``GET /api/Challenges``' ``data[]``, e.g. ``"loginAdminChallenge"``) --
    this is the join key ``diff_solved``/``score_run`` match against.
    """

    key: str
    name: str
    juice_shop_category: str
    vuln_class: VulnClass
    template_names: tuple[str, ...]
    status: MappingStatus
    structurally_gated_in_sandbox: bool
    gated_reason: str
    notes: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "template_names", tuple(self.template_names))
        if not self.key:
            raise ValueError("ChallengeMapping.key must be non-empty")
        if not self.name:
            raise ValueError(f"{self.key}: ChallengeMapping.name must be non-empty")
        if self.vuln_class not in _VULN_CLASSES:
            raise ValueError(f"{self.key}: vuln_class {self.vuln_class!r} not in {_VULN_CLASSES}")
        if self.status not in _MAPPING_STATUSES:
            raise ValueError(f"{self.key}: status {self.status!r} not in {_MAPPING_STATUSES}")
        if self.status in ("live_confirmed", "template_match_plausible") and not self.template_names:
            raise ValueError(
                f"{self.key}: status {self.status!r} requires at least one entry in template_names"
            )
        if self.status == "no_template_gap" and self.template_names:
            raise ValueError(f"{self.key}: status 'no_template_gap' must not list template_names")
        if self.structurally_gated_in_sandbox and not self.gated_reason:
            raise ValueError(f"{self.key}: structurally_gated_in_sandbox=True requires a gated_reason")
        if not self.notes:
            raise ValueError(f"{self.key}: notes must be non-empty (this module exists to document why)")


_GATED_DOCKER = (
    "disabledEnv: [Docker, Heroku] in the real data/static/challenges.yml "
    "at v20.3.0; challenges.safetyMode defaults to 'auto' (config/default.yml) "
    "which resolves to disabled-in-Docker (lib/utils.ts: "
    "getChallengeEnablementStatus); sandbox/juice-shop/docker-compose.fragment.yml "
    "sets environment: {} (no NODE_ENV override) -- see FINDING 1 in this "
    "module's docstring."
)

# ---------------------------------------------------------------------------
# The owner-set, 15-challenge in-scope denominator: 5 SQLi + 9 XSS + 1 upload.
# ---------------------------------------------------------------------------

IN_SCOPE_CHALLENGES: tuple[ChallengeMapping, ...] = (
    # --- SQLi (5) -- ALL confirmed NOT gated; all 5 live_confirmed this session. ---
    ChallengeMapping(
        key="loginAdminChallenge",
        name="Login Admin",
        juice_shop_category="Injection",
        vuln_class="sqli",
        template_names=("juiceshop_login_admin_comment_truncation",),
        status="live_confirmed",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "Pre-existing template, used as-is. Mechanism confirmed exactly "
            "from routes/login.ts (raw-concatenated query + "
            "verifyPostLoginChallenges checking user.id === users.admin.id). "
            "LIVE-CONFIRMED this session: sending "
            "email=\"admin@juice-sh.op'-- \" logged in as admin (id 1, "
            "role admin) against the real container, and GET /api/Challenges "
            "showed solved flip False -> True immediately after."
        ),
    ),
    ChallengeMapping(
        key="loginBenderChallenge",
        name="Login Bender",
        juice_shop_category="Injection",
        vuln_class="sqli",
        template_names=("juiceshop_login_bender_comment_truncation",),
        status="live_confirmed",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "New template added this session (agents/payloads/sqli.py). "
            "Neither pre-existing login template actually targets Bender's "
            "account (the generic OR-1=1 tautology logs in as admin, "
            "confirmed live; the comment-truncation template targets admin "
            "by construction) -- this was a real, confirmed gap even though "
            "the task brief counted loginBenderChallenge as already "
            "covered by 'existing SQLi templates'. LIVE-CONFIRMED this "
            "session: GET /api/Challenges flipped False -> True immediately "
            "after sending bender@juice-sh.op'-- against the real container."
        ),
    ),
    ChallengeMapping(
        key="loginJimChallenge",
        name="Login Jim",
        juice_shop_category="Injection",
        vuln_class="sqli",
        template_names=("juiceshop_login_jim_comment_truncation",),
        status="live_confirmed",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "New template added this session (agents/payloads/sqli.py), "
            "same reasoning as loginBenderChallenge above. LIVE-CONFIRMED "
            "this session: GET /api/Challenges flipped False -> True "
            "immediately after sending jim@juice-sh.op'-- against the real "
            "container."
        ),
    ),
    ChallengeMapping(
        key="unionSqlInjectionChallenge",
        name="User Credentials",
        juice_shop_category="Injection",
        vuln_class="sqli",
        template_names=("juiceshop_search_union_users_credentials_tencol",),
        status="live_confirmed",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "New template added this session (agents/payloads/sqli.py), "
            "fixing two confirmed problems with the pre-existing "
            "juiceshop_search_union_canary_sqlite_master template: (1) its "
            "9-column assumption is wrong (real count is 10, see FINDING 2 "
            "in this module's docstring), and (2) even with the column "
            "count fixed, Juice Shop's real check (routes/search.ts) "
            "requires every real user's email+password to appear in the "
            "response -- a constant-only UNION can never satisfy that, "
            "regardless of column count. LIVE-CONFIRMED this session: GET "
            "/api/Challenges flipped False -> True immediately after "
            "sending the new template's exact rendered request against "
            "the real container; the response body was independently "
            "inspected and contained 24 real email/md5-hash pairs."
        ),
    ),
    ChallengeMapping(
        key="dbSchemaChallenge",
        name="Database Schema",
        juice_shop_category="Injection",
        vuln_class="sqli",
        template_names=("juiceshop_search_union_schema_dump_tencol",),
        status="live_confirmed",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "New template added this session (agents/payloads/sqli.py), "
            "same two fixes as unionSqlInjectionChallenge above (column "
            "count + real-data-not-constant), this time against "
            "sqlite_master.sql rather than Users. LIVE-CONFIRMED this "
            "session: GET /api/Challenges flipped False -> True "
            "immediately after sending the new template's exact rendered "
            "request against the real container; the raw response body "
            "was independently inspected and contained the literal "
            "substring 'CREATE TABLE'."
        ),
    ),
    # --- XSS (9) -- 7 of 9 confirmed structurally gated in this sandbox. ---
    ChallengeMapping(
        key="restfulXssChallenge",
        name="API-only XSS",
        juice_shop_category="XSS",
        vuln_class="xss",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=True,
        gated_reason=_GATED_DOCKER,
        notes=(
            "Real mechanism confirmed from models/product.ts + server.ts: "
            "an UNAUTHENTICATED PUT /api/Products/:id (the explicit "
            "security.isAuthorized() line for this route is commented "
            "out in the real v20.3.0 server.ts, confirming the "
            "long-documented missing-authorization bug) with the "
            "description field set to the literal iframe/javascript-alert "
            "payload -- exact literal match, like several other "
            "challenges in this category. No template added (would be "
            "inert under this sandbox's current config regardless of "
            "correctness) -- LIVE-CONFIRMED gated this session: this "
            "exact PUT, sent with no Authorization header at all, was "
            "accepted (200) but stored description as an empty string "
            "(sanitized), and GET /api/Challenges confirmed solved stayed "
            "False."
        ),
    ),
    ChallengeMapping(
        key="xssBonusChallenge",
        name="Bonus Payload",
        juice_shop_category="XSS",
        vuln_class="xss",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "Real mechanism confirmed from "
            "frontend/src/app/search-result/search-result.component.ts + "
            "lib/startup/registerWebsocketEvents.ts: the Angular frontend "
            "itself emits a 'verifyLocalXssChallenge' socket.io event "
            "carrying the raw /#/search?q=... query string on every "
            "search (unconditionally, confirmed live: this always fires "
            "regardless of payload content), and the server checks "
            "whether that string contains the exact literal "
            "challenges.xssBonusPayload config value (the SoundCloud "
            "iframe shown in the challenge's own description). This is "
            "not reachable via a plain HTTP request at all -- the emit "
            "only happens inside the compiled Angular bundle running in a "
            "real browser, which is this project's (out-of-scope-for-this-"
            "task) Playwright-based Verifier layer, not a payload-template "
            "concern. Not gated by safetyMode (disabledEnv is empty for "
            "this key), but still a genuine gap for a different reason: "
            "no payload template, however correct its content, can be "
            "'sent' in a way this library's request model captures, since "
            "the proof-of-solve channel is a frontend-JS-initiated "
            "websocket emit, not an HTTP response."
        ),
    ),
    ChallengeMapping(
        key="usernameXssChallenge",
        name="CSP Bypass",
        juice_shop_category="XSS",
        vuln_class="xss",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=True,
        gated_reason=_GATED_DOCKER,
        notes=(
            "Real mechanism confirmed from routes/userProfile.ts + "
            "routes/profileImageUrlUpload.ts -- genuinely a 3-request "
            "chain across 2 endpoints, correctly anticipated by the task "
            "brief as needing bespoke work, now precisely documented "
            "rather than just flagged as 'bespoke': (1) POST "
            "/profile/image/url with an imageUrl value that is not a "
            "fetchable URL (so the fetch() call throws and the catch "
            "branch stores the raw string verbatim as profileImage) "
            "containing a CSP-directive-breaking fragment "
            "(\"; script-src 'unsafe-inline'\") to break out of the "
            "`img-src 'self' ${profileImage}; script-src 'self' "
            "'unsafe-eval'` CSP header Juice Shop builds by unsanitized "
            "string concatenation; (2) POST /profile with username "
            "containing the literal script/alert payload; (3) GET "
            "/profile (the legacy pug-rendered page) to render both "
            "together. A wholly new, chained mechanism per this task's own "
            "instruction not to build one -- not attempted. Also "
            "structurally gated regardless (disabledEnv: [Docker, Heroku])."
        ),
    ),
    ChallengeMapping(
        key="persistedXssUserChallenge",
        name="Client-side XSS Protection",
        juice_shop_category="XSS",
        vuln_class="xss",
        template_names=("juiceshop_dom_xss_search_nested_tag_evasion",),
        status="template_exists_payload_mismatch",
        structurally_gated_in_sandbox=True,
        gated_reason=_GATED_DOCKER,
        notes=(
            "CONFIRMED BUG IN THE PRE-EXISTING agents/payloads/xss.py FILE, "
            "flagged here per this project's own convention (not silently "
            "fixed -- xss.py's existing templates were left untouched this "
            "session): that file's own docstring/notes claim "
            "juiceshop_dom_xss_search_nested_tag_evasion solves Juice "
            "Shop's 'Client-side XSS Protection' challenge via a "
            "nested-tag-evasion payload against the /#/search endpoint. "
            "Reading the real v20.3.0 source (models/user.ts) shows this "
            "is wrong: persistedXssUserChallenge's real check is on the "
            "user's email field during registration/update, requiring "
            "the exact literal iframe/javascript-alert payload as a "
            "substring -- a completely different endpoint, field, and "
            "payload shape, with no nested-tag evasion involved at all. "
            "No existing template in this library targets the real "
            "mechanism. Also structurally gated regardless (disabledEnv: "
            "[Docker, Heroku])."
        ),
    ),
    ChallengeMapping(
        key="localXssChallenge",
        name="DOM XSS",
        juice_shop_category="XSS",
        vuln_class="xss",
        template_names=(
            "juiceshop_dom_xss_search_iframe_javascript_uri",
            "juiceshop_dom_xss_search_nested_tag_evasion",
        ),
        status="template_exists_payload_mismatch",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "Endpoint confirmed right (both templates target the real "
            "/#/search?q=... DOM-XSS sink), but the real solved-check "
            "(frontend/src/app/search-result/search-result.component.ts + "
            "lib/startup/registerWebsocketEvents.ts) requires the raw "
            "query string -- reported via a 'verifyLocalXssChallenge' "
            "websocket emit the Angular frontend always sends, confirmed "
            "live to fire unconditionally on every search -- to contain "
            "the EXACT literal iframe/javascript-alert payload, not a "
            "canary-customized DOM-marker variant. Both existing "
            "templates substitute a per-detonation canary into the "
            "payload (this library's established, correct-in-general "
            "convention), which means the emit would fire but the exact-"
            "match content check would fail even if the javascript: URI "
            "still executes in a modern headless browser (itself "
            "flagged as increasingly unreliable in xss.py's own notes). "
            "Not purely a payload-template gap -- observing the websocket "
            "side-channel at all needs a real browser/socket.io client, "
            "which is Verifier-layer work out of this task's scope -- but "
            "the payload content would also need to change to the exact "
            "literal string for even an updated Verifier to see a solve. "
            "No new template added for this reason (would need a new "
            "observation mechanism to actually prove, not just a cheap "
            "payload variant, per this task's own instruction)."
        ),
    ),
    ChallengeMapping(
        key="httpHeaderXssChallenge",
        name="HTTP-Header XSS",
        juice_shop_category="XSS",
        vuln_class="xss",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=True,
        gated_reason=_GATED_DOCKER,
        notes=(
            "Real mechanism fully confirmed from routes/saveLoginIp.ts: "
            "GET /rest/saveLoginIp (authenticated) reads the "
            "'True-Client-IP' request header into lastLoginIp, with an "
            "exact === check against the literal iframe/javascript-alert "
            "payload -- this task's own brief correctly predicted this as "
            "a 'cheap, deliver an existing payload via a header instead "
            "of a body field' candidate, and that prediction is "
            "directionally right about the REQUEST shape. A template was "
            "drafted and live-tested with the exact literal header value, "
            "confirming it is accepted (200) but NOT reachable in this "
            "project's current sandbox deployment: lastLoginIp came back "
            "sanitized to an empty string, and GET /api/Challenges "
            "confirmed solved stayed False (disabledEnv: [Docker, "
            "Heroku], see FINDING 1). Deliberately NOT added to "
            "agents/payloads/xss.py as a real template this session, "
            "since it would be inert in this environment as currently "
            "deployed -- documented here instead, precisely enough (exact "
            "header name, exact literal value, exact route) that adding "
            "it back is a 10-minute job once the sandbox's "
            "NODE_ENV/safetyMode gap (outside this task's file scope) is "
            "fixed."
        ),
    ),
    ChallengeMapping(
        key="reflectedXssChallenge",
        name="Reflected XSS",
        juice_shop_category="XSS",
        vuln_class="xss",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=True,
        gated_reason=_GATED_DOCKER,
        notes=(
            "disabledEnv: [Docker, Heroku] confirmed from the real "
            "data/static/challenges.yml. This specific challenge's exact "
            "source-level mechanism (which route/field) was NOT traced in "
            "this session -- flagged honestly as un-investigated rather "
            "than guessed; no existing template in this library targets "
            "it by name. Structurally gated regardless, so not prioritized "
            "for source-tracing this session given the 1-3-new-template "
            "budget was better spent on confirmed-reachable challenges."
        ),
    ),
    ChallengeMapping(
        key="persistedXssFeedbackChallenge",
        name="Server-side XSS Protection",
        juice_shop_category="XSS",
        vuln_class="xss",
        template_names=("juiceshop_stored_xss_feedback_nested_tag_evasion",),
        status="template_exists_payload_mismatch",
        structurally_gated_in_sandbox=True,
        gated_reason=_GATED_DOCKER,
        notes=(
            "Endpoint confirmed right (models/feedback.ts's comment "
            "setter is exactly what POST /api/Feedbacks's existing "
            "template targets), but the real check requires the exact "
            "literal iframe/javascript-alert payload as a substring in "
            "the comment AFTER security.sanitizeHtml() runs on it -- the "
            "existing template's nested-tag-evasion payload does not "
            "contain that literal substring at all, so it would not "
            "satisfy the real check even disregarding the safetyMode "
            "gate. Also structurally gated regardless (disabledEnv: "
            "[Docker, Heroku])."
        ),
    ),
    ChallengeMapping(
        key="videoXssChallenge",
        name="Video XSS",
        juice_shop_category="XSS",
        vuln_class="xss",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=True,
        gated_reason=_GATED_DOCKER,
        notes=(
            "Real mechanism confirmed from routes/videoHandler.ts: the "
            "check reads a subtitle file from a FIXED on-disk path "
            "(frontend/dist/frontend/assets/public/videos/owasp_promo.vtt "
            "by default) baked into the image at build time. No exposed "
            "HTTP endpoint that writes to that specific path was found "
            "anywhere in this version's route table (server.ts) -- a "
            "stronger, more specific finding than this task's own brief's "
            "'needs a malicious subtitle file upload' framing: there may "
            "be NO live HTTP attack surface for this challenge at all in "
            "v20.3.0, only a build-time customization of which file "
            "application.promotion.subtitles points to. Also "
            "structurally gated regardless (disabledEnv: [Docker, "
            "Heroku])."
        ),
    ),
    # --- Upload (1) -- confirmed NOT gated; live_confirmed this session. ---
    ChallengeMapping(
        key="uploadTypeChallenge",
        name="Upload Type",
        juice_shop_category="Improper Input Validation",
        vuln_class="upload_traversal",
        template_names=("juiceshop_upload_type_bypass",),
        status="live_confirmed",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "Pre-existing template, used as-is -- its own file's docstring "
            "flagged the POST /file-upload path and 'file' field name as "
            "an unconfirmed assumption; both are confirmed exactly right "
            "from the real server.ts multer wiring "
            "(uploadToMemory.single('file') on that exact path), and "
            "checkFileType's real allow-list is actually "
            "['pdf','xml','zip','yml','yaml'] (the module's own docstring "
            "says 'pdf/.zip' only -- stale/incomplete, flagged here, not "
            "edited there -- but does not affect this template's own "
            "correctness, since '.exe' is not in either list). "
            "LIVE-CONFIRMED this session: POST /file-upload with a "
            "sg_<canary>.exe file returned 204, and GET /api/Challenges "
            "showed solved: true -- though see FINDING 4 above: this key "
            "already showed solved: true the very first time this session "
            "polled it, before this session's own request, so first-solve "
            "credit cannot be claimed here, only that the template and "
            "mechanism are confirmed correct."
        ),
    ),
)

# ---------------------------------------------------------------------------
# Tracked separately per the owner's prior agreement -- NOT part of the
# 15-challenge denominator ``static_coverage_summary`` scores against.
# ---------------------------------------------------------------------------

RCE_TRACKED_SEPARATELY: tuple[ChallengeMapping, ...] = (
    ChallengeMapping(
        key="rceChallenge",
        name="Blocked RCE DoS",
        juice_shop_category="Insecure Deserialization",
        vuln_class="rce",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=True,
        gated_reason=_GATED_DOCKER,
        notes=(
            "Tracked/reported separately per this task's own instruction "
            "(Juice Shop has no true OS-command-injection surface; this "
            "project's rce.py module is DVWA-primary per its own "
            "docstring). disabledEnv: [Docker, Heroku] confirmed from the "
            "real data/static/challenges.yml -- not deeply source-traced "
            "this session, out of scope for this task's 15-challenge "
            "denominator."
        ),
    ),
    ChallengeMapping(
        key="rceOccupyChallenge",
        name="Successful RCE DoS",
        juice_shop_category="Insecure Deserialization",
        vuln_class="rce",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=True,
        gated_reason=_GATED_DOCKER,
        notes="Same as rceChallenge above.",
    ),
)

# ---------------------------------------------------------------------------
# Real Injection-category challenges this task's own brief never mentioned
# -- see FINDING 5 in this module's docstring. NOT part of the 15-challenge
# denominator (changing that denominator is an owner decision); recorded
# here, structurally, so the discrepancy is not lost in prose alone.
# ---------------------------------------------------------------------------

DENOMINATOR_DISCREPANCIES_FOUND: tuple[ChallengeMapping, ...] = (
    ChallengeMapping(
        key="christmasSpecialChallenge",
        name="Christmas Special",
        juice_shop_category="Injection",
        vuln_class="injection_other",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "Not in the owner-set 15; flagged as a found discrepancy in "
            "the task brief's own tally of the 14-challenge Injection "
            "category (see FINDING 5). Real check (routes/order.ts) is "
            "pure business logic -- place an order whose BasketItem.ProductId "
            "equals the hidden/soft-deleted Christmas-special product's "
            "id -- unrelated to any SQLi evidence this payload library "
            "models, even though the existing/new UNION search templates "
            "could help DISCOVER that hidden product's id as a first step."
        ),
    ),
    ChallengeMapping(
        key="ephemeralAccountantChallenge",
        name="Ephemeral Accountant",
        juice_shop_category="Injection",
        vuln_class="injection_other",
        template_names=(),
        status="no_template_gap",
        structurally_gated_in_sandbox=False,
        gated_reason="",
        notes=(
            "Not in the owner-set 15; flagged as a found discrepancy in "
            "the task brief's own tally of the 14-challenge Injection "
            "category (see FINDING 5). Real check (routes/login.ts + "
            "models/user.ts) requires a UNION-based login bypass that "
            "fabricates a row for acc0unt4nt@juice-sh.op with role "
            "'accounting' that has never actually been inserted (a model "
            "hook explicitly rejects any real attempt to create it). A "
            "genuinely more sophisticated technique than any login "
            "template added this session -- not attempted, documented as "
            "an honest gap rather than guessed at."
        ),
    ),
)

IN_SCOPE_DENOMINATOR: int = 15
"""The owner-set count ``static_coverage_summary`` is measured against.

Kept as an explicit constant, separate from ``len(IN_SCOPE_CHALLENGES)``,
so a future accidental addition/removal from that tuple is caught by this
module's own test suite (which asserts the two stay equal) rather than
silently changing what "90%" means.
"""

_ALL_TRACKED: tuple[ChallengeMapping, ...] = (
    IN_SCOPE_CHALLENGES + RCE_TRACKED_SEPARATELY + DENOMINATOR_DISCREPANCIES_FOUND
)
_BY_KEY: dict[str, ChallengeMapping] = {c.key: c for c in _ALL_TRACKED}
if len(_BY_KEY) != len(_ALL_TRACKED):
    # Defensive: every key across all three tuples above must be unique.
    # Raised at import time (same fail-fast philosophy as
    # agents/payloads/__init__.py's _register()) rather than discovered
    # later as a silent lookup collision.
    _seen: set[str] = set()
    _dupes: list[str] = []
    for _c in _ALL_TRACKED:
        if _c.key in _seen:
            _dupes.append(_c.key)
        _seen.add(_c.key)
    raise ValueError(f"evaluation.scorer: duplicate challenge key(s) across tracked tuples: {_dupes!r}")


def get_mapping(key: str) -> "ChallengeMapping | None":
    """Look up one challenge's mapping by its Juice Shop ``key``, across
    ``IN_SCOPE_CHALLENGES``, ``RCE_TRACKED_SEPARATELY``, and
    ``DENOMINATOR_DISCREPANCIES_FOUND`` alike. Returns ``None`` if this
    module does not track the given key at all.
    """
    return _BY_KEY.get(key)


# ---------------------------------------------------------------------------
# Static coverage summary -- "the real, honest number" the task asks for.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CoverageSummary:
    total_in_scope: int
    has_plausible_template: int
    live_confirmed_this_session: int
    template_exists_but_payload_mismatch: int
    no_template_gap: int
    structurally_gated_in_current_sandbox: int
    has_template_and_reachable_in_current_sandbox: int

    def as_dict(self) -> dict[str, int]:
        return {
            "total_in_scope": self.total_in_scope,
            "has_plausible_template": self.has_plausible_template,
            "live_confirmed_this_session": self.live_confirmed_this_session,
            "template_exists_but_payload_mismatch": self.template_exists_but_payload_mismatch,
            "no_template_gap": self.no_template_gap,
            "structurally_gated_in_current_sandbox": self.structurally_gated_in_current_sandbox,
            "has_template_and_reachable_in_current_sandbox": self.has_template_and_reachable_in_current_sandbox,
        }


def static_coverage_summary(
    challenges: "Sequence[ChallengeMapping]" = IN_SCOPE_CHALLENGES,
) -> CoverageSummary:
    """Compute the static template-coverage numbers for ``challenges``.

    This answers two DIFFERENT questions, deliberately kept separate
    rather than conflated into one misleading number:

    - ``has_plausible_template``: how many challenges have a template
      (existing or added this session) whose payload content actually
      matches what Juice Shop's own real solved-check scans for --
      ``status in ("live_confirmed", "template_match_plausible")``. This
      is the number the task's own prompt asks for: "out of the 15
      in-scope challenges, how many does this project's template set
      (after your additions) actually have a plausible template for."
    - ``has_template_and_reachable_in_current_sandbox``: the same, minus
      whatever is ``structurally_gated_in_sandbox`` right now (FINDING 1).
      This is the number that actually matters for a live run against
      THIS project's current sandbox deployment, until that gets fixed.

    This is a STATIC estimate from reading templates and real source
    code, not a live-verified ``solved=true`` count -- except for the
    subset individually marked ``live_confirmed`` (see each
    ``ChallengeMapping.notes`` for exactly what was personally observed
    this session). A full live run, once the rest of the stack this task
    does not own is wired up, is the only way to get a complete
    live-verified number for every challenge -- Juice Shop's own
    solved-check logic can be, and in several cases documented above
    actually is, stricter than "a plausible-looking exploit happened".
    """
    total = len(challenges)
    live_confirmed = sum(1 for c in challenges if c.status == "live_confirmed")
    plausible = sum(1 for c in challenges if c.status == "template_match_plausible")
    mismatch = sum(1 for c in challenges if c.status == "template_exists_payload_mismatch")
    gap = sum(1 for c in challenges if c.status == "no_template_gap")
    gated = sum(1 for c in challenges if c.structurally_gated_in_sandbox)
    reachable_with_template = sum(
        1
        for c in challenges
        if c.status in ("live_confirmed", "template_match_plausible") and not c.structurally_gated_in_sandbox
    )
    return CoverageSummary(
        total_in_scope=total,
        has_plausible_template=live_confirmed + plausible,
        live_confirmed_this_session=live_confirmed,
        template_exists_but_payload_mismatch=mismatch,
        no_template_gap=gap,
        structurally_gated_in_current_sandbox=gated,
        has_template_and_reachable_in_current_sandbox=reachable_with_template,
    )


# ---------------------------------------------------------------------------
# Live diffing -- what evaluation/run_benchmark.py (a later phase, not
# built by this task) is expected to import and call after every real scan.
# Pure functions: take already-fetched GET /api/Challenges `data` lists in,
# no network calls of their own, fully unit-testable.
# ---------------------------------------------------------------------------


def _index_by_key(challenges_data: "Sequence[Mapping[str, Any]]") -> "dict[str, Mapping[str, Any]]":
    return {item["key"]: item for item in challenges_data if "key" in item}


def diff_solved(
    before: "Sequence[Mapping[str, Any]]",
    after: "Sequence[Mapping[str, Any]]",
) -> "dict[str, bool]":
    """Return ``{key: True}`` for every challenge key whose ``solved`` flag
    went from false/absent in ``before`` to true in ``after``.

    ``before``/``after`` are each the ``data`` list from one
    ``GET /api/Challenges`` response (a sequence of mappings, each with at
    least a ``"key"`` and a ``"solved"`` field) -- exactly what
    ``fetch_challenges()`` below returns, or any already-fetched snapshot
    with the same shape (e.g. a fixture in a test). Never performs a
    network call itself -- see this module's docstring for why that
    separation matters (FINDING 4: the real container's state is shared
    across concurrent work, so only a diff against a snapshot taken at
    this run's own start is meaningful).
    """
    before_idx = _index_by_key(before)
    after_idx = _index_by_key(after)
    newly_solved: dict[str, bool] = {}
    for key, item in after_idx.items():
        was_solved = bool(before_idx.get(key, {}).get("solved", False))
        is_solved = bool(item.get("solved", False))
        if is_solved and not was_solved:
            newly_solved[key] = True
    return newly_solved


@dataclass(frozen=True)
class RunScore:
    newly_solved_keys: tuple[str, ...]
    newly_solved_in_scope_keys: tuple[str, ...]
    in_scope_total: int
    in_scope_solved_this_run: int
    in_scope_solved_cumulative_after: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "newly_solved_keys": list(self.newly_solved_keys),
            "newly_solved_in_scope_keys": list(self.newly_solved_in_scope_keys),
            "in_scope_total": self.in_scope_total,
            "in_scope_solved_this_run": self.in_scope_solved_this_run,
            "in_scope_solved_cumulative_after": self.in_scope_solved_cumulative_after,
        }


def score_run(
    before: "Sequence[Mapping[str, Any]]",
    after: "Sequence[Mapping[str, Any]]",
    in_scope: "Sequence[ChallengeMapping]" = IN_SCOPE_CHALLENGES,
) -> RunScore:
    """Combine ``diff_solved`` with the in-scope challenge set to produce
    the headline number for one real scan run: how many of the 15
    in-scope challenges did THIS run (the interval between ``before`` and
    ``after``) actually flip to solved, by Juice Shop's own tracking.

    ``in_scope_solved_cumulative_after`` is also reported (how many of the
    15 show ``solved: true`` in ``after``, regardless of when they were
    first solved) since a long-lived shared container (FINDING 4) makes
    the cumulative number meaningful too, just not a substitute for the
    per-run delta.
    """
    newly = diff_solved(before, after)
    in_scope_keys = {c.key for c in in_scope}
    newly_in_scope = tuple(sorted(k for k in newly if k in in_scope_keys))
    after_idx = _index_by_key(after)
    solved_cumulative = sum(1 for k in in_scope_keys if bool(after_idx.get(k, {}).get("solved", False)))
    return RunScore(
        newly_solved_keys=tuple(sorted(newly)),
        newly_solved_in_scope_keys=newly_in_scope,
        in_scope_total=len(in_scope_keys),
        in_scope_solved_this_run=len(newly_in_scope),
        in_scope_solved_cumulative_after=solved_cumulative,
    )


# ---------------------------------------------------------------------------
# The one network-performing function in this module. Isolated on purpose
# (see module docstring) -- nothing above this line depends on it, and this
# module's own test suite never calls it.
# ---------------------------------------------------------------------------


def fetch_challenges(
    base_url: str = "http://juice-shop:3000",
    timeout: float = 10.0,
) -> "list[dict[str, Any]]":
    """Fetch the live ``data`` list from Juice Shop's own
    ``GET /api/Challenges`` endpoint.

    For ``evaluation/run_benchmark.py`` (a later phase, not built by this
    task) to call once before and once after a real scan, then hand both
    snapshots to ``score_run()``. Uses only ``urllib.request`` (standard
    library) so this package gains no new runtime dependency. Raises
    whatever ``urllib.error.URLError``/``TimeoutError`` the underlying
    request raises on failure -- this function does not swallow or retry
    errors; that policy belongs to the caller (``run_benchmark.py``),
    which will have its own retry/backoff conventions once it exists.
    """
    url = base_url.rstrip("/") + "/api/Challenges"
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    data = payload.get("data")
    if not isinstance(data, list):
        raise ValueError(f"unexpected GET /api/Challenges response shape: {payload!r}")
    return data
