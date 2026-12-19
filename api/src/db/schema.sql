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
CREATE UNIQUE INDEX IF NOT EXISTS one_selected_target ON heimdall.targets (selected) WHERE selected;

CREATE TABLE IF NOT EXISTS heimdall.runs (
    run_id          text PRIMARY KEY,
    target_id       text NOT NULL REFERENCES heimdall.targets,
    revision        text NOT NULL,
    status          text NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED')),
    phase           text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    error           text,
    idempotency_key text NOT NULL UNIQUE,
    request         jsonb NOT NULL,
    snapshot        jsonb,
    report          jsonb
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_run ON heimdall.runs (target_id) WHERE status IN ('QUEUED', 'RUNNING');

CREATE TABLE IF NOT EXISTS heimdall.jobs (
    job_id           text PRIMARY KEY,
    run_id           text NOT NULL UNIQUE REFERENCES heimdall.runs,
    status           text NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'LEASED', 'DONE')),
    attempt          integer NOT NULL DEFAULT 0,
    lease_token      text,
    lease_expires_at timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now()
);
