-- db/schema.sql
--
-- SentinelGate durable store: scan state, evidence reports, human_review
-- decisions, and the target allowlist. Plain SQL, no extensions required.
--
-- This is the durable system of record resolved in docs/api-contract.md
-- Sec3a/Sec5 (2026-10-31 owner decision, see to-do.md): the per-scan
-- backend is ephemeral (api/openapi.yaml's FastAPI process lives only for
-- one scan), so the dashboard -- backed by this schema -- is promoted to
-- the durable system of record for (a) every evidence report ever
-- received, keyed by (commit_sha|image_digest), so a later recheck has
-- something to re-derive gate_verdict from, and (b) human_review decisions
-- recorded against a finding via the dashboard's one narrow write surface,
-- POST /reviews (guardrails/POLICY.md Sec6.3).
--
-- Idempotent by construction: every DDL statement uses IF NOT EXISTS, so
-- running this file twice against the same database is a no-op the second
-- time, not an error. There is no separate versioned-migration tool here
-- (e.g. Alembic) -- the brief for this module asked for one idempotent
-- schema.sql, not a migration framework, so none was built; if the schema
-- needs to evolve later, add new idempotent ALTER TABLE ... IF NOT EXISTS
-- statements to this same file rather than editing existing CREATE TABLE
-- statements in place (they will not re-run against an existing table).
--
-- NOT auto-applied by docker-compose.yml: the top-level compose file does
-- not mount this file into postgres's /docker-entrypoint-initdb.d, and
-- that mount point only runs on a *first* container start against an
-- empty data volume anyway (postgres-data may already be initialized).
-- Apply this file explicitly via db.repository.apply_schema(conn), which
-- wraps the whole file in one transaction, or `psql ... -f db/schema.sql`.
--
-- Ground truth this file was written against (read in full, not
-- summarized, before any table below was designed):
--   api/evidence_report.schema.json   -- Finding/GateVerdict/InconclusiveReason shapes
--   api/openapi.yaml                  -- ScanCreateRequest/ScanStatus/LlmConfig/Budget
--   docs/api-contract.md Sec1,3,3a,5  -- endpoints, gate-verdict derivation, HITL, dashboard contract
--   guardrails/POLICY.md Sec3,6       -- target allowlist, HITL R1-R9 outcome table, Sec6.2 async contract
--   guardrails/config.schema.json     -- target_allowlist array shape
--   sandbox/*/docker-compose.fragment.yml -- container/network names for the allowlist seed

-- ============================================================================
-- scans
--
-- One row per POST /scans invocation (scan_id is minted fresh every call --
-- docs/api-contract.md Sec1/guardrails/POLICY.md Sec6.2.3 -- so this is NOT
-- the stable key a human_review decision or a recheck binds to; that key is
-- (commit_sha|image_digest, finding_id), see human_reviews below).
-- ============================================================================
CREATE TABLE IF NOT EXISTS scans (
    scan_id                 uuid PRIMARY KEY,

    -- At least one of commit_sha/image_digest identifies the *build* this
    -- scan gates, distinct from scan_id (api/evidence_report.schema.json's
    -- own top-level anyOf requirement). Postgres CAN express this
    -- reasonably as a CHECK constraint (a plain two-column nullability OR),
    -- so it IS enforced here at the DB layer, not punted to the
    -- application layer -- see the scans_commit_or_digest_required
    -- constraint below.
    commit_sha              text,
    image_digest            text,

    -- target.ref is always required (TargetSelector.ref in
    -- api/openapi.yaml); target.name is an optional display-name override
    -- and may not be known yet at scan-creation time (filled in from the
    -- resolved target definition file by the time the evidence report
    -- lands), hence nullable.
    target_ref              text NOT NULL,
    target_name             text,

    -- Echo of ScanCreateRequest.vuln_classes (api/openapi.yaml), or the
    -- full default set. Uniqueness (schema's uniqueItems) is not enforced
    -- here -- Postgres CHECK constraints cannot contain subqueries, and a
    -- plain array-equality-to-its-own-dedup trick is more machinery than
    -- this gets elsewhere in this file for comparatively low value, since
    -- the request-time JSON Schema already enforces it before this table
    -- is ever written to. Left to the caller.
    vuln_classes_requested  text[] NOT NULL,

    llm_provider            text NOT NULL DEFAULT 'local',
    llm_model               text,

    status                  text NOT NULL DEFAULT 'queued',

    -- Null until the scan is terminal (completed/failed) -- ScanStatus's
    -- own documented invariant, docs/api-contract.md Sec1.
    gate_verdict            text,
    inconclusive_reason     text,

    started_at              timestamptz,
    finished_at             timestamptz,
    created_at              timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT scans_commit_or_digest_required
        CHECK (commit_sha IS NOT NULL OR image_digest IS NOT NULL),
    CONSTRAINT scans_commit_sha_format
        CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{7,40}$'),
    CONSTRAINT scans_image_digest_format
        CHECK (image_digest IS NULL OR image_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT scans_vuln_classes_valid
        CHECK (
            cardinality(vuln_classes_requested) >= 1
            AND vuln_classes_requested <@ ARRAY['sqli', 'xss', 'rce', 'upload_traversal']::text[]
        ),
    CONSTRAINT scans_llm_provider_valid
        CHECK (llm_provider IN ('local', 'openai', 'anthropic')),
    CONSTRAINT scans_status_valid
        CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    CONSTRAINT scans_gate_verdict_valid
        CHECK (gate_verdict IS NULL OR gate_verdict IN ('pass', 'block', 'inconclusive')),
    CONSTRAINT scans_inconclusive_reason_valid
        CHECK (
            inconclusive_reason IS NULL
            OR inconclusive_reason IN (
                'sandbox_failure', 'telemetry_failure', 'timeout', 'budget_exhausted',
                'internal_error', 'coverage_not_proven', 'awaiting_human_review'
            )
        ),
    -- api/evidence_report.schema.json: inconclusive_reason is required
    -- exactly when gate_verdict=inconclusive, and absent otherwise. This is
    -- a single-row biconditional (both sides reference only this row's own
    -- columns), so it IS fully expressible as one CHECK. While gate_verdict
    -- IS NULL (scan not yet terminal), `gate_verdict = 'inconclusive'`
    -- evaluates to NULL and the whole expression is accepted (NULL, not
    -- FALSE) -- this constraint only starts binding once gate_verdict is
    -- actually set.
    CONSTRAINT scans_inconclusive_reason_biconditional
        CHECK ((gate_verdict = 'inconclusive') = (inconclusive_reason IS NOT NULL)),
    -- docs/api-contract.md Sec1: a terminal scan (completed/failed) always
    -- carries a gate_verdict; status=failed always carries
    -- gate_verdict=inconclusive specifically, never null. Both are
    -- single-row checks on this table's own columns.
    CONSTRAINT scans_terminal_has_verdict
        CHECK (status NOT IN ('completed', 'failed') OR gate_verdict IS NOT NULL),
    CONSTRAINT scans_failed_is_inconclusive
        CHECK (status <> 'failed' OR gate_verdict = 'inconclusive')
);

-- Supports the "join path from scans(commit_sha, image_digest)" to
-- findings/human_reviews that get_report_by_commit_or_digest,
-- record_human_review, and get_pending_reviews all need
-- (guardrails/POLICY.md Sec6.2.4). Partial: most rows will have exactly
-- one of the two columns set (occasionally both), so indexing only the
-- non-null side keeps these small and avoids indexing rows that can never
-- match an equality lookup on that column.
CREATE INDEX IF NOT EXISTS scans_commit_sha_idx
    ON scans (commit_sha) WHERE commit_sha IS NOT NULL;
CREATE INDEX IF NOT EXISTS scans_image_digest_idx
    ON scans (image_digest) WHERE image_digest IS NOT NULL;

-- ============================================================================
-- evidence_reports
--
-- The complete evidence report document (api/evidence_report.schema.json),
-- stored verbatim as jsonb -- Postgres is the source of truth a later
-- recheck re-derives gate_verdict from (guardrails/POLICY.md Sec6.2.3), so
-- the whole document is kept, not normalized away. `findings` below is an
-- additive projection of the parts of this jsonb the dashboard/review-
-- lookup hot paths need, not a replacement for it.
-- ============================================================================
CREATE TABLE IF NOT EXISTS evidence_reports (
    -- Primary key on scan_id (not a separate surrogate id): a scan
    -- produces exactly one evidence report, and keying on scan_id directly
    -- is what makes a re-POST of the same report (orchestrator retry with
    -- backoff, docs/api-contract.md Sec3a) an idempotent overwrite rather
    -- than an accumulating duplicate.
    scan_id       uuid PRIMARY KEY REFERENCES scans (scan_id) ON DELETE CASCADE,
    report        jsonb NOT NULL,
    received_at   timestamptz NOT NULL DEFAULT now(),

    -- Cheap internal-consistency check: the stored jsonb's own scan_id
    -- must agree with the fk column it's filed under. Cast the jsonb TEXT
    -- value to uuid (rather than casting the uuid column to text) so an
    -- uppercase UUID string -- valid under the evidence schema's
    -- format:uuid, which does not constrain case -- still compares equal;
    -- scan_id::text would always render lowercase and could reject an
    -- otherwise-valid report on a pure case mismatch.
    CONSTRAINT evidence_reports_scan_id_matches_report
        CHECK ((report ->> 'scan_id')::uuid = scan_id)
);

-- ============================================================================
-- findings
--
-- Normalized projection of evidence_reports.report -> findings[], so the
-- dashboard and the review-lookup-by-(commit_sha|image_digest, finding_id)
-- query (guardrails/POLICY.md Sec6.2.4) don't have to query into jsonb on
-- their hot paths. `summary` is included even though the task's own column
-- list didn't name it, because guardrails/POLICY.md Sec6.3's "list pending
-- reviews" interface contract needs finding details in the listing itself,
-- and Finding.summary is a required field on every finding -- cheap to
-- keep flat alongside the rest of this projection rather than re-opening
-- the jsonb just for that one field on every dashboard list render.
-- ============================================================================
CREATE TABLE IF NOT EXISTS findings (
    -- Finding.id (the jsonb's own `id`) is only unique WITHIN one scan's
    -- report, never globally -- so the primary key is the pair, not
    -- finding_id alone. This also directly satisfies the brief's "index on
    -- (scan_id, finding_id)" requirement: a primary key is a unique index.
    scan_id         uuid NOT NULL REFERENCES scans (scan_id) ON DELETE CASCADE,
    finding_id      text NOT NULL,

    vuln_class      text NOT NULL,
    verdict         text NOT NULL,
    confidence      double precision NOT NULL,
    summary         text NOT NULL,
    agent_type      text NOT NULL,
    review_status   text NOT NULL,
    coverage_ref    text,
    created_at      timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (scan_id, finding_id),

    CONSTRAINT findings_vuln_class_valid
        CHECK (vuln_class IN ('sqli', 'xss', 'rce', 'upload_traversal')),
    CONSTRAINT findings_verdict_valid
        CHECK (verdict IN ('confirmed_exploitable', 'not_exploitable', 'inconclusive')),
    CONSTRAINT findings_confidence_range
        CHECK (confidence >= 0 AND confidence <= 1),
    CONSTRAINT findings_agent_type_valid
        CHECK (agent_type IN ('static', 'dynamic')),
    CONSTRAINT findings_review_status_valid
        CHECK (review_status IN ('not_applicable', 'reviewable')),
    -- api/evidence_report.schema.json: a not_exploitable finding always
    -- requires coverage_ref (R4-R7); a non-confirmed finding with no
    -- coverage proof must instead be verdict=inconclusive (R8). Single-row
    -- check, fully expressible.
    CONSTRAINT findings_not_exploitable_requires_coverage
        CHECK (verdict <> 'not_exploitable' OR coverage_ref IS NOT NULL)
);

-- get_pending_reviews' hot path: findings currently flagged reviewable
-- (guardrails/POLICY.md Sec6.1 R2/R5/R6 only -- a small slice of all rows).
CREATE INDEX IF NOT EXISTS findings_reviewable_idx
    ON findings (review_status) WHERE review_status = 'reviewable';

-- ============================================================================
-- human_reviews
--
-- A recorded human_review decision (guardrails/POLICY.md Sec6.2), bound to
-- (commit_sha|image_digest, finding_id) -- never scan_id, which is minted
-- fresh on every POST /scans call and would make a decision unreachable
-- from a later recheck of the same build (Sec6.2.3).
--
-- DESIGN CHOICE (documented per the brief's own request): a finding may
-- have at most one LIVE decision. This is enforced as two partial unique
-- indexes below, not plain table-level UNIQUE constraints, specifically so
-- the uniqueness is scoped to "rows where that identifier is actually
-- present" via an explicit WHERE predicate, rather than relying on a reader
-- correctly recalling that a plain UNIQUE constraint's default NULLS
-- DISTINCT behavior already happens to do the right thing here. That
-- distinction matters because Postgres 15+ also offers an opt-in `UNIQUE
-- NULLS NOT DISTINCT` -- if someone "tightened" a plain UNIQUE constraint
-- on (commit_sha, finding_id) to that mode later, every digest-only review
-- of e.g. finding "sqli-1" (each for a different, unrelated build
-- identified only by image_digest) would start colliding with every other
-- digest-only review of "sqli-1", since they'd all share commit_sha=NULL.
-- The explicit `WHERE commit_sha IS NOT NULL` partial index can't silently
-- regress that way. Re-review (recording a second, superseding decision
-- for the same finding) is therefore deliberately NOT supported by this
-- schema as an accidental side effect of inserting a duplicate row -- it is
-- out of scope for this phase and should be a new, explicit feature
-- (e.g. a `superseded_at` column or a decisions-history table) if ever
-- needed, not a relaxation of this uniqueness rule.
-- ============================================================================
CREATE TABLE IF NOT EXISTS human_reviews (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    commit_sha          text,
    image_digest        text,
    finding_id          text NOT NULL,

    decision            text NOT NULL,
    reviewer_identity    text NOT NULL,
    -- Required (non-empty) specifically when decision=confirm_not_exploitable
    -- (guardrails/POLICY.md Sec6.2.5) -- this is the only decision that can
    -- turn a BLOCK/INCONCLUSIVE outcome into PASS, so it's the only one
    -- that needs justification. The application layer (db/repository.py)
    -- is the primary enforcement point here (per the brief), but the DB
    -- layer backstops it too: note the explicit `reason IS NOT NULL AND`
    -- below -- `reason <> ''` alone would be silently satisfied (CHECK
    -- treats a NULL result as passing, not failing) if reason were NULL,
    -- which would defeat the point of this constraint entirely.
    reason              text,
    recorded_at         timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT human_reviews_commit_or_digest_required
        CHECK (commit_sha IS NOT NULL OR image_digest IS NOT NULL),
    CONSTRAINT human_reviews_commit_sha_format
        CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{7,40}$'),
    CONSTRAINT human_reviews_image_digest_format
        CHECK (image_digest IS NULL OR image_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT human_reviews_decision_valid
        CHECK (decision IN ('confirm_exploitable', 'confirm_not_exploitable')),
    CONSTRAINT human_reviews_reason_required_when_not_exploitable
        CHECK (
            decision <> 'confirm_not_exploitable'
            OR (reason IS NOT NULL AND btrim(reason) <> '')
        )
);

CREATE UNIQUE INDEX IF NOT EXISTS human_reviews_commit_finding_uidx
    ON human_reviews (commit_sha, finding_id) WHERE commit_sha IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS human_reviews_digest_finding_uidx
    ON human_reviews (image_digest, finding_id) WHERE image_digest IS NOT NULL;

-- ============================================================================
-- target_allowlist
--
-- Durable copy of guardrails/config.schema.json's target_allowlist array --
-- the mitmproxy bridge and the orchestrator both need to agree with this
-- set (guardrails/POLICY.md Sec3). Any target not in this table is
-- rejected before any agent is spawned.
-- ============================================================================
CREATE TABLE IF NOT EXISTS target_allowlist (
    target_id             text PRIMARY KEY,
    base_url              text NOT NULL,
    network_class         text NOT NULL,
    isolation_claim       text NOT NULL,
    authorization_basis   text,

    CONSTRAINT target_allowlist_target_id_format
        CHECK (target_id ~ '^[a-z0-9][a-z0-9-]{1,63}$'),
    CONSTRAINT target_allowlist_base_url_format
        CHECK (base_url ~ '^https?://'),
    CONSTRAINT target_allowlist_network_class_valid
        CHECK (network_class IN ('sandbox-private', 'external-intentional')),
    CONSTRAINT target_allowlist_isolation_claim_valid
        CHECK (isolation_claim IN ('container', 'none')),
    -- Mirrors config.schema.json's allOf conditionals exactly: external-
    -- intentional targets get no isolation claim at all and must state why
    -- they're authorized; sandbox-private targets must claim container
    -- isolation (and nothing stronger -- there is deliberately no 'kernel'
    -- value anywhere in this project, see api/evidence_report.schema.json's
    -- SandboxIsolationLevel).
    CONSTRAINT target_allowlist_external_requires_basis
        CHECK (
            network_class <> 'external-intentional'
            OR (isolation_claim = 'none' AND authorization_basis IS NOT NULL AND btrim(authorization_basis) <> '')
        ),
    CONSTRAINT target_allowlist_sandbox_private_is_container
        CHECK (network_class <> 'sandbox-private' OR isolation_claim = 'container')
);

-- Seed: juice-shop and dvwa, the two sandbox targets this prototype ships.
--
-- ASSUMPTION TO RECONCILE (flagged per this task's own brief -- the
-- mitmproxy-bridge agent's allowlist file was not visible to this task; as
-- of this writing, telemetry/, orchestrator/, dashboard/, verifier/,
-- agents/, llm/, and rag/ were all checked and contain no allowlist file
-- yet to reconcile against): target_id values ("juice-shop", "dvwa") are
-- this task's own convention -- short, readable, and valid against
-- config.schema.json's target_id pattern -- not copied from another
-- agent's file. base_url values are the sandbox containers' own Docker
-- DNS names and ports, taken directly from
-- sandbox/juice-shop/docker-compose.fragment.yml (container_name
-- sentinelgate-juice-shop, port 3000) and sandbox/dvwa/docker-compose.fragment.yml
-- (container_name sentinelgate-dvwa, port 80) -- both containers are on
-- internal-only networks with no published ports, reachable only through
-- the mitmproxy dual-homed bridge, so this base_url is the upstream address
-- behind that proxy, not a directly browsable URL from the host. If the
-- mitmproxy-bridge agent's own allowlist file uses different target_ids or
-- a different upstream-addressing convention, reconcile the two by editing
-- this seed, not the other way around (this file is additive/idempotent;
-- editing existing rows here is safe, re-running this file is not what
-- changes them).
--
-- DVWA-SPECIFIC NOTE (read in full per this task's own brief before
-- touching anything DVWA-related): DVWA's security level is NOT determined
-- by this table, or by the DEFAULT_SECURITY_LEVEL env var alone -- a
-- `security` request cookie overrides both, unconditionally, with no CSRF
-- check (sandbox/dvwa/docker-compose.fragment.yml's own comment, confirmed
-- against digininja/DVWA's source). Pinning that cookie on every DVWA
-- request is the mitmproxy bridge's job (sandbox/README.md Sec4), not
-- this schema's -- this table only records DVWA's allowlist identity and
-- base_url, nothing about its runtime security-level behavior.
-- base_url uses Compose *service* names (juice-shop, dvwa), not container_name
-- (sentinelgate-juice-shop, sentinelgate-dvwa) -- confirmed as the actual integration
-- contract by telemetry/mitmproxy's own live verification and by the DVWA fragment's
-- own DB_SERVER: dvwa-db setting (service name, not container name). These URLs are
-- the logical target routed THROUGH the mitmproxy proxy (localhost:8080), not dialed
-- directly -- see telemetry/mitmproxy/FLOW_LOG_FORMAT.md.
INSERT INTO target_allowlist (target_id, base_url, network_class, isolation_claim, authorization_basis)
VALUES
    ('juice-shop', 'http://juice-shop:3000', 'sandbox-private', 'container', NULL),
    ('dvwa', 'http://dvwa:80', 'sandbox-private', 'container', NULL)
ON CONFLICT (target_id) DO NOTHING;

-- ============================================================================
-- llm_vendors
--
-- Appended by a later task: dashboard-managed registry of LLM provider/
-- vendor configurations an operator can add through the config UI -- "add
-- more API keys or vendors for the app to use" (that task's own brief).
-- NOT YET read by orchestrator or agents (out of that task's scope, both
-- owned elsewhere): a row here registers a vendor in the durable store
-- only. Wiring an actual scan's LLM call to consult this table is a
-- separate, not-yet-built integration task -- see dashboard/vendors.py's
-- own module docstring and that task's final write-up.
--
-- provider_type is constrained to the exact three values
-- api/evidence_report.schema.json's LlmProvider enum allows (local|
-- openai|anthropic) -- deliberately never a fourth literal value such as
-- "groq": a Groq/NVIDIA-NIM-style vendor is OpenAI-*compatible* (same
-- request/response shape, a different base_url) and is modelled as
-- provider_type='openai' with a non-default base_url, exactly matching
-- how agents/llm_client.py's OpenAIChatClient already works (its base_url
-- constructor parameter exists for precisely this). vendor_label is the
-- free-form, human-facing identifier (e.g. "groq", "nvidia_nim",
-- "openai-prod") that actually lets an operator tell several
-- same-provider_type entries apart -- the column that makes "add more API
-- keys or vendors" mean something beyond the three base provider types.
--
-- base_url NULLABILITY -- A DELIBERATE, DOCUMENTED CHOICE (this column's
-- own originating brief asked for exactly this reasoning, because its own
-- two descriptions of the rule disagreed with each other): base_url is
-- nullable for EVERY provider_type, including openai/anthropic, not only
-- local. NULL means "use that provider SDK's own real default endpoint"
-- (agents/llm_client.py's DEFAULT_OPENAI_BASE_URL / DEFAULT_ANTHROPIC_BASE_URL
-- constants, resolved at the point of use, never by this schema); a
-- non-null value overrides it, which a Groq/NVIDIA-NIM-style entry MUST
-- set (otherwise its key would be sent to the real OpenAI/Anthropic
-- endpoint and fail). No CHECK constraint here enforces "base_url
-- required unless this is really OpenAI/Anthropic proper": nothing in
-- this row -- not provider_type, and not vendor_label, which is
-- explicitly free-form/human-facing rather than a machine discriminator
-- -- can tell "a plain openai entry intentionally using OpenAI's own
-- endpoint" apart from "an openai-shaped entry that forgot to set
-- base_url for a non-OpenAI host". A CHECK constraint trying to enforce
-- that distinction would have no column to test it against, so it was
-- not built as something that cannot actually be correct.
--
-- api_key_source models three mutually exclusive ways a vendor's key is
-- obtained, matching this project's existing BYOK convention
-- (guardrails/config.schema.json's llm_routing.cloud_opt_in.api_key_env
-- field already uses the identical "store only the env var NAME, never a
-- value" pattern this table's 'env_var' option reuses):
--   'none'      -- provider_type='local' only; Ollama needs no key.
--   'env_var'   -- zero-storage option, preferred wherever it fits: this
--                  row names an environment variable (api_key_env_var)
--                  the dashboard process already has set; the actual
--                  value is never read, copied, or stored by this table,
--                  only resolved at the point of use, from that process's
--                  own environment, every time it is needed.
--   'encrypted' -- a raw key pasted once through the config UI,
--                  immediately Fernet-encrypted (dashboard/crypto.py)
--                  before it ever reaches this table.
-- masked_api_key is computed ONCE, at write time (dashboard/crypto.mask_secret),
-- alongside encrypted_api_key -- never derived by decrypting on a later
-- read, so a read path that only needs the masked display form
-- (dashboard/vendors.list_vendors) never touches the encryption key or
-- the ciphertext at all; this table never stores that key itself.
--
-- id has no DEFAULT (no gen_random_uuid()) -- deliberately matching
-- scans.scan_id's own convention above: the caller (dashboard/vendors.py)
-- mints a uuid.uuid4() in Python and passes it in, the same split every
-- other id in this schema already uses.
--
-- vendor_label's uniqueness is an inline table CONSTRAINT, not a separate
-- CREATE UNIQUE INDEX statement -- verified (not assumed) that a raw-SQL
-- parse of a table-level UNIQUE constraint produces a plain `Constraint`
-- node inside this CREATE TABLE's own column list, never a top-level
-- IndexStmt, so it cannot collide with db/tests/test_repository.py's
-- existing assertion that the only UNIQUE IndexStmts in this whole file
-- are human_reviews' own two partial indexes.
-- ============================================================================
CREATE TABLE IF NOT EXISTS llm_vendors (
    id                  uuid PRIMARY KEY,
    vendor_label        text NOT NULL,
    provider_type       text NOT NULL,
    base_url            text,
    model_default       text,
    api_key_source      text NOT NULL,
    api_key_env_var     text,
    encrypted_api_key   bytea,
    masked_api_key      text,
    pool_group          text,
    enabled             boolean NOT NULL DEFAULT true,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT llm_vendors_vendor_label_unique
        UNIQUE (vendor_label),
    CONSTRAINT llm_vendors_vendor_label_not_blank
        CHECK (btrim(vendor_label) <> ''),
    CONSTRAINT llm_vendors_provider_type_valid
        CHECK (provider_type IN ('local', 'openai', 'anthropic')),
    CONSTRAINT llm_vendors_api_key_source_valid
        CHECK (api_key_source IN ('none', 'env_var', 'encrypted')),
    CONSTRAINT llm_vendors_api_key_env_var_format
        CHECK (api_key_env_var IS NULL OR api_key_env_var ~ '^[A-Z_][A-Z0-9_]*$'),

    -- local needs no key at all -- Ollama's own base_url/model defaults
    -- cover it, and this is the one provider_type with zero BYOK concept.
    CONSTRAINT llm_vendors_local_has_no_key_source
        CHECK (provider_type <> 'local' OR api_key_source = 'none'),

    -- The three api_key_source values are mutually exclusive in which of
    -- api_key_env_var/encrypted_api_key they populate -- one explicit
    -- per-value CHECK each (not inferred from the others), both NOT NULL
    -- above on provider_type/api_key_source themselves so neither
    -- comparison below can be vacuously satisfied by a NULL left side --
    -- this file's own human_reviews comment already warns that a CHECK
    -- over a NULL column passes rather than fails.
    CONSTRAINT llm_vendors_none_has_no_key_material
        CHECK (
            api_key_source <> 'none'
            OR (api_key_env_var IS NULL AND encrypted_api_key IS NULL)
        ),
    CONSTRAINT llm_vendors_env_var_source_shape
        CHECK (
            api_key_source <> 'env_var'
            OR (api_key_env_var IS NOT NULL AND encrypted_api_key IS NULL)
        ),
    CONSTRAINT llm_vendors_encrypted_source_shape
        CHECK (
            api_key_source <> 'encrypted'
            OR (encrypted_api_key IS NOT NULL AND api_key_env_var IS NULL)
        ),

    -- masked_api_key is only ever computed alongside encrypted_api_key
    -- (dashboard/crypto.mask_secret, at write time) -- the two must be
    -- present or absent together. Biconditional, same style as this
    -- file's own scans_inconclusive_reason_biconditional above.
    CONSTRAINT llm_vendors_masked_key_biconditional
        CHECK ((masked_api_key IS NULL) = (encrypted_api_key IS NULL))
);

-- pool_group: a free-form tag letting several vendor entries later be
-- grouped as a rotation pool -- not consumed by anything yet (that task's
-- own brief), just a column + a cheap partial index the data model needs
-- to support it when something eventually does.
CREATE INDEX IF NOT EXISTS llm_vendors_pool_group_idx
    ON llm_vendors (pool_group) WHERE pool_group IS NOT NULL;
CREATE INDEX IF NOT EXISTS llm_vendors_enabled_idx
    ON llm_vendors (enabled) WHERE enabled;
