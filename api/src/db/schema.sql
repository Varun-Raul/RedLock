-- Scan tables from docs/CONTRACT.md section 6. Runs at every start, so keep each statement repeatable.
-- Separate from db/schema.sql, the older sandbox draft. Reports describe weaknesses: treat this data as confidential.
CREATE SCHEMA IF NOT EXISTS heimdall;

CREATE TABLE IF NOT EXISTS heimdall.targets (
    target_id   text PRIMARY KEY,
    name        text NOT NULL,
    environment text NOT NULL,
    source_type text NOT NULL,
    location    text NOT NULL,
    revision    text NOT NULL,
    selected    boolean NOT NULL DEFAULT false,
    UNIQUE (source_type, location)
);
-- Hidden: left out of the repository list, with its runs kept. Choosing it again shows it.
ALTER TABLE heimdall.targets ADD COLUMN IF NOT EXISTS hidden boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS one_selected_target ON heimdall.targets (selected) WHERE selected;

CREATE TABLE IF NOT EXISTS heimdall.runs (
    run_id          text PRIMARY KEY,
    target_id       text NOT NULL REFERENCES heimdall.targets,
    revision        text NOT NULL,
    status          text NOT NULL DEFAULT 'QUEUED'
                    CHECK (status IN ('QUEUED', 'RUNNING', 'AWAITING_REVIEW', 'COMPLETED', 'FAILED')),
    phase           text,
    mode            text NOT NULL DEFAULT 'CODE_SCAN' CHECK (mode IN ('CODE_SCAN', 'SCRIPTED')),
    policy_version  text NOT NULL DEFAULT 'scan-rules-1',
    created_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    error           text,
    idempotency_key text NOT NULL UNIQUE,
    request         jsonb NOT NULL,
    snapshot        jsonb,
    report          jsonb
);
-- AWAITING_REVIEW still blocks a second run on the same target: a pending decision is still in progress.
CREATE UNIQUE INDEX IF NOT EXISTS one_active_run ON heimdall.runs (target_id)
    WHERE status IN ('QUEUED', 'RUNNING', 'AWAITING_REVIEW');

-- A run needs two jobs for the sandbox flow (RUN_ATTACKS, then RESUME_REVIEW once a decision is made), so
-- run_id is no longer unique here. payload carries the decision for a RESUME job (docs/BACKEND_HANDOFF.md).
CREATE TABLE IF NOT EXISTS heimdall.jobs (
    job_id           text PRIMARY KEY,
    run_id           text NOT NULL REFERENCES heimdall.runs,
    kind             text NOT NULL DEFAULT 'RUN' CHECK (kind IN ('RUN', 'RESUME')),
    payload          jsonb,
    status           text NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'LEASED', 'DONE')),
    attempt          integer NOT NULL DEFAULT 0,
    lease_token      text,
    lease_expires_at timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS jobs_run_id ON heimdall.jobs (run_id);

-- Sandbox runs only (docs/CONTRACT.md section 7). One row per decision actually accepted; a repeat
-- POST /runs/{id}/decision for the same bundle is refused before it reaches this table (see store.js).
CREATE TABLE IF NOT EXISTS heimdall.decisions (
    idempotency_key text PRIMARY KEY,
    run_id          text NOT NULL REFERENCES heimdall.runs,
    bundle_digest   text NOT NULL,
    reviewer_id     text NOT NULL,
    disposition     text NOT NULL CHECK (disposition IN ('APPROVE', 'REJECT', 'REQUEST_EVIDENCE')),
    reason          text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_id, bundle_digest)
);
