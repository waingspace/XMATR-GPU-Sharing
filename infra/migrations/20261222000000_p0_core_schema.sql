-- XMATR P0 core schema (WP-2: database schema migration).
-- Defines the core tables (nodes, tasks, task_attempts) and indexes.
--
-- Idempotent: every CREATE uses IF NOT EXISTS so the file can be applied
-- repeatedly (e.g. re-run by hand or by sqlx after a partial apply) without
-- error. sqlx tracks applied versions in _sqlx_migrations; the IF NOT EXISTS
-- guards also make a raw `psql -f` re-run a no-op.
--
-- Table creation order respects foreign-key dependencies:
--   organizations -> users -> nodes -> tasks -> task_attempts
--   then outbox_events / audit_events / usage_records.
--
-- Migration discipline (append-only after the first persistent deploy):
--   * Once this file has run against a persistent database, do NOT edit it.
--     sqlx checksum-verifies applied versions in _sqlx_migrations, so editing
--     an applied migration makes the control plane fail-fast at boot with a
--     checksum mismatch until the database is rebuilt or _sqlx_migrations is
--     reset. Put subsequent schema changes in a NEW timestamped file under
--     infra/migrations/ instead.
--   * IF NOT EXISTS only guards objects that do not exist yet; it silently
--     skips an object that already exists with a *different* definition. To
--     change an existing object, add a new migration that ALTERs it — never
--     repoint this file's CREATE.

-- organizations -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS organizations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active',  -- active / suspended / deleted
    tier            TEXT NOT NULL DEFAULT 'pilot',   -- pilot / basic / enterprise
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_organizations_status ON organizations(status);

-- users ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id),
    username        TEXT NOT NULL,
    email           TEXT,
    role            TEXT NOT NULL DEFAULT 'member',   -- admin / member / read_only / api
    platform_role   TEXT,                             -- ops_admin (P1)
    api_key_hash    TEXT,                             -- bcrypt hash only
    status          TEXT NOT NULL DEFAULT 'active',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at   TIMESTAMPTZ,
    UNIQUE (organization_id, username)
);
CREATE INDEX IF NOT EXISTS idx_users_org ON users(organization_id);

-- nodes ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS nodes (
    id              TEXT PRIMARY KEY,                 -- ed25519 public key fingerprint
    owner_org_id    UUID REFERENCES organizations(id),
    pool_id         TEXT NOT NULL DEFAULT 'default',  -- default / assured / shadow
    region          TEXT NOT NULL DEFAULT 'local',
    owner_user_id   UUID REFERENCES users(id),
    hostname        TEXT,
    node_version    TEXT NOT NULL,
    os_family       TEXT,
    gpu_model       TEXT,
    gpu_vram_mb     INTEGER,
    driver_version  TEXT,
    cuda_version    TEXT,
    capabilities_version TEXT NOT NULL,
    health_status   TEXT NOT NULL DEFAULT 'unknown',  -- online/offline/unhealthy/paused/verifying
    local_policy    JSONB NOT NULL DEFAULT '{}',
    last_heartbeat  TIMESTAMPTZ,
    total_tasks_run INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'active',   -- active / suspended / banned
    -- mTLS client cert <-> ed25519 identity binding (security check #3):
    -- at registration cert_fingerprint must equal id; re-checked on every connect.
    cert_fingerprint TEXT,                               -- sha256 fingerprint
    cert_serial     TEXT,                               -- cert serial, anti-replay
    cert_not_after  TIMESTAMPTZ,                        -- rotate 30d before expiry
    revoked_at      TIMESTAMPTZ,                         -- non-null = revoked, connect denied
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- platform self-operated pool must not be bound to a customer org.
    CHECK (pool_id <> 'platform' OR owner_org_id IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_nodes_health ON nodes(health_status) WHERE health_status NOT IN ('offline');
CREATE INDEX IF NOT EXISTS idx_nodes_gpu ON nodes(gpu_model, gpu_vram_mb);
CREATE INDEX IF NOT EXISTS idx_nodes_pool ON nodes(pool_id, health_status, region);

-- tasks ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tasks (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id     UUID NOT NULL REFERENCES organizations(id),
    submitter_user_id   UUID NOT NULL REFERENCES users(id),
    template_id         TEXT NOT NULL,
    template_version    TEXT NOT NULL,
    template_digest     TEXT NOT NULL,                -- manifest sha256
    idempotency_key     TEXT NOT NULL,
    input_objects       JSONB NOT NULL DEFAULT '{}',
    params              JSONB NOT NULL DEFAULT '{}',
    resource_claim      JSONB NOT NULL DEFAULT '{}',
    result_retention_days INTEGER NOT NULL DEFAULT 30,
    data_classification TEXT NOT NULL DEFAULT 'PUBLIC',
    service_tier        TEXT NOT NULL DEFAULT 'standard', -- standard / assured
    status              TEXT NOT NULL DEFAULT 'CREATED',
    version             INTEGER NOT NULL DEFAULT 1,   -- optimistic lock
    status_updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, idempotency_key),
    CHECK (service_tier IN ('standard', 'assured'))
);
CREATE INDEX IF NOT EXISTS idx_tasks_queue ON tasks(status, created_at)
    WHERE status IN ('CREATED', 'VALIDATED', 'QUEUED');
CREATE INDEX IF NOT EXISTS idx_tasks_org_list ON tasks(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tasks_submitter ON tasks(submitter_user_id, created_at DESC);

-- task_attempts -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS task_attempts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id         UUID NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    attempt_number  INTEGER NOT NULL,
    lease_token     TEXT NOT NULL,                    -- JWT signature digest, not full text
    lease_expires_at TIMESTAMPTZ NOT NULL,
    lease_assigned_at TIMESTAMPTZ,                    -- node ack time
    node_id         TEXT REFERENCES nodes(id),
    status          TEXT NOT NULL,                    -- LEASED/PREPARING/RUNNING/UPLOADING/VERIFYING/SUCCEEDED/FAILED_*/CANCELLED
    error_code      TEXT,
    error_message   TEXT,
    retry_count     INTEGER NOT NULL DEFAULT 0,
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    result_manifest JSONB,
    result_digest   TEXT,
    UNIQUE (task_id, attempt_number),
    CHECK (attempt_number >= 1),
    CHECK (status IN ('LEASED', 'PREPARING', 'RUNNING', 'UPLOADING', 'VERIFYING', 'SUCCEEDED', 'FAILED_TRANSIENT', 'FAILED_PERMANENT', 'FAILED_FINAL', 'CANCELLED'))
);
-- Critical invariant: a task may have at most ONE active lease at a time.
-- UNIQUE(task_id, attempt_number) cannot enforce this (two attempts can both
-- be LEASED), so a partial unique index forces it at the DB layer — without
-- it, "no double-active execution from lease races" cannot be proven.
-- VERIFYING is included: an attempt under verification is still an active
-- lease and must block a new LEASED for the same task.
CREATE UNIQUE INDEX IF NOT EXISTS uq_attempts_single_active ON task_attempts(task_id)
    WHERE status IN ('LEASED', 'PREPARING', 'RUNNING', 'UPLOADING', 'VERIFYING');
CREATE INDEX IF NOT EXISTS idx_attempts_task ON task_attempts(task_id, attempt_number);
CREATE INDEX IF NOT EXISTS idx_attempts_lease_expiry ON task_attempts(status, lease_expires_at)
    WHERE status IN ('LEASED', 'PREPARING', 'RUNNING');

-- outbox_events (append-only; the unique dispatch path outbox -> Redis) ------
-- One row per event (a task attempt emits several); consumers deduplicate by
-- `id` (at-least-once delivery). `payload` is required and carries the full
-- event JSON — there is no per-aggregate idempotency column.
CREATE TABLE IF NOT EXISTS outbox_events (
    id               BIGSERIAL PRIMARY KEY,
    aggregate_type   TEXT NOT NULL,
    aggregate_id     TEXT NOT NULL,
    event_type       TEXT NOT NULL,
    payload          JSONB NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at     TIMESTAMPTZ,                     -- NULL = not yet delivered
    publish_attempts INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT
);
CREATE INDEX IF NOT EXISTS idx_outbox_unpublished ON outbox_events(id) WHERE published_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_outbox_aggregate ON outbox_events(aggregate_type, aggregate_id, created_at DESC);

-- audit_events (append-only; never UPDATE/DELETE) ---------------------------
CREATE TABLE IF NOT EXISTS audit_events (
    id              BIGSERIAL PRIMARY KEY,
    actor_type      TEXT NOT NULL,                    -- user / node / system
    actor_id        TEXT NOT NULL,
    organization_id UUID,
    action          TEXT NOT NULL,
    target_type     TEXT NOT NULL,
    target_id       TEXT,
    result          TEXT NOT NULL,                    -- success / failure
    error_code      TEXT,
    trace_id        TEXT,
    details         JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_org_time ON audit_events(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_events(target_type, target_id, created_at DESC);

-- usage_records (P0/P1 record only, no billing) -----------------------------
CREATE TABLE IF NOT EXISTS usage_records (
    id              BIGSERIAL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id),
    task_id         UUID NOT NULL REFERENCES tasks(id),
    attempt_id      UUID NOT NULL REFERENCES task_attempts(id),
    node_id         TEXT REFERENCES nodes(id),
    template_id     TEXT NOT NULL,
    hardware_tier   TEXT,
    compute_seconds INTEGER NOT NULL,
    gpu_vram_mb     INTEGER,
    data_in_bytes   BIGINT NOT NULL DEFAULT 0,
    data_out_bytes  BIGINT NOT NULL DEFAULT 0,
    retries_count   INTEGER NOT NULL DEFAULT 0,
    verification_attempts INTEGER NOT NULL DEFAULT 0,
    metering_version TEXT NOT NULL,
    is_validated    BOOLEAN NOT NULL DEFAULT FALSE,
    is_billed       BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_usage_org_day ON usage_records(organization_id, created_at);
CREATE INDEX IF NOT EXISTS idx_usage_template ON usage_records(template_id, created_at);
