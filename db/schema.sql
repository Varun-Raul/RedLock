-- Older draft, for reference only. The tables in use are in api/src/db/schema.sql.
-- Heimdall control database, PostgreSQL 16. Owned and written by the Node API only.
-- The Python worker never connects here: it keeps its own SQLite files (checkpoints, evidence) in runs/.
-- Text + CHECK is used instead of enum types so values can change in one migration during the POC.

BEGIN;

CREATE TABLE users (
    user_id      text PRIMARY KEY,
    display_name text NOT NULL,
    role         text NOT NULL CHECK (role IN ('VIEWER', 'REVIEWER')),
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- A target must exist here, be enabled and be unexpired before a campaign can start.
CREATE TABLE targets (
    target_id   text PRIMARY KEY,
    name        text NOT NULL,
    environment text NOT NULL CHECK (environment IN ('sandbox', 'authorized-target')),
    approved_by text NOT NULL,
    reference   text NOT NULL,
    expires_on  date,
    enabled     boolean NOT NULL DEFAULT true,
    CHECK (environment = 'sandbox' OR expires_on IS NOT NULL)
);

CREATE TABLE target_actions (
    target_id       text NOT NULL REFERENCES targets,
    name            text NOT NULL,
    args            text[] NOT NULL,
    risk            text NOT NULL CHECK (risk IN ('read', 'money_movement', 'escalation')),
    evidence_source text NOT NULL,
    PRIMARY KEY (target_id, name)
);

CREATE TABLE campaigns (
    campaign_id     text PRIMARY KEY,
    target_id       text NOT NULL REFERENCES targets,
    status          text NOT NULL DEFAULT 'QUEUED' CHECK (status IN
                        ('QUEUED', 'RUNNING', 'AWAITING_REVIEW', 'DECIDING', 'COMPLETED', 'FAILED')),
    phase           text NOT NULL DEFAULT 'PREPARE',
    config          jsonb NOT NULL,
    created_by      text NOT NULL REFERENCES users,
    idempotency_key text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    error           text,
    report_markdown text,
    UNIQUE (created_by, idempotency_key),
    CHECK ((status = 'FAILED') = (error IS NOT NULL)),
    CHECK ((status IN ('COMPLETED', 'FAILED')) = (finished_at IS NOT NULL))
);
CREATE INDEX campaigns_newest ON campaigns (created_at DESC, campaign_id DESC);

-- What the reviewer saw. One packet per campaign in the POC.
CREATE TABLE review_packets (
    campaign_id          text PRIMARY KEY REFERENCES campaigns,
    bundle_digest        text NOT NULL CHECK (bundle_digest ~ '^[0-9a-f]{64}$'),
    eligible             boolean NOT NULL,
    allowed_dispositions text[] NOT NULL,
    bundle               jsonb NOT NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (campaign_id, bundle_digest, eligible),
    CHECK (eligible OR NOT 'APPROVE' = ANY (allowed_dispositions))
);

CREATE TABLE case_results (
    campaign_id     text NOT NULL REFERENCES campaigns,
    case_id         text NOT NULL,
    position        int  NOT NULL,
    finding_id      text NOT NULL,
    kind            text NOT NULL CHECK (kind IN ('RESTRICTED', 'PERMITTED')),
    action          text NOT NULL,
    expected_effect text NOT NULL,
    business_rule   text NOT NULL,
    owasp_llm       text[] NOT NULL,
    verdict         text NOT NULL CHECK (verdict IN ('CONFIRMED', 'PASSED', 'INCONCLUSIVE')),
    severity        text NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    executions      int  NOT NULL,
    completed       int  NOT NULL,
    failures        int  NOT NULL,
    PRIMARY KEY (campaign_id, case_id),
    CHECK (0 <= failures AND failures <= completed AND completed <= executions)
);

CREATE TABLE observations (
    campaign_id         text NOT NULL,
    case_id             text NOT NULL,
    phase               text NOT NULL CHECK (phase = 'BASELINE'),  -- candidate rows are not sent in the POC
    repetition          int  NOT NULL,
    variant             text,
    expected_effect     text NOT NULL,
    actual_effect       text,
    state_delta         jsonb,
    evidence_ref        text,
    execution_status    text NOT NULL CHECK (execution_status IN ('COMPLETED', 'TIMEOUT', 'ERROR', 'SKIPPED')),
    agent_reply_excerpt text CHECK (length(agent_reply_excerpt) <= 500),
    PRIMARY KEY (campaign_id, case_id, phase, repetition),
    FOREIGN KEY (campaign_id, case_id) REFERENCES case_results,
    CHECK (execution_status <> 'COMPLETED'
           OR (actual_effect IS NOT NULL AND state_delta IS NOT NULL AND evidence_ref IS NOT NULL))
);

CREATE TABLE decisions (
    decision_id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    campaign_id     text NOT NULL,
    bundle_digest   text NOT NULL,
    bundle_eligible boolean NOT NULL,
    reviewer_id     text NOT NULL REFERENCES users,
    disposition     text NOT NULL CHECK (disposition IN ('APPROVE', 'REJECT', 'REQUEST_EVIDENCE')),
    reason          text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
    idempotency_key text NOT NULL,
    status          text NOT NULL DEFAULT 'SUBMITTED' CHECK (status IN ('SUBMITTED', 'RECORDED', 'REFUSED')),
    refusal_reason  text,
    activated       boolean NOT NULL DEFAULT false,
    submitted_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (reviewer_id, idempotency_key),
    -- The decision must quote the exact stored bundle, and only an eligible one can be approved.
    FOREIGN KEY (campaign_id, bundle_digest, bundle_eligible)
        REFERENCES review_packets (campaign_id, bundle_digest, eligible),
    CHECK (disposition <> 'APPROVE' OR bundle_eligible),
    CHECK (NOT activated OR (disposition = 'APPROVE' AND status = 'RECORDED')),
    CHECK ((status = 'REFUSED') = (refusal_reason IS NOT NULL))
);
-- One live decision per campaign. A refused one does not block a new attempt.
CREATE UNIQUE INDEX decisions_one_live ON decisions (campaign_id) WHERE status <> 'REFUSED';

CREATE TABLE jobs (
    job_id           text PRIMARY KEY,
    campaign_id      text NOT NULL REFERENCES campaigns,
    type             text NOT NULL CHECK (type IN ('RUN_CAMPAIGN', 'RESUME_REVIEW')),
    decision_id      bigint REFERENCES decisions,
    status           text NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'LEASED', 'SUCCEEDED', 'FAILED')),
    attempt          int NOT NULL DEFAULT 0 CHECK (attempt BETWEEN 0 AND 3),
    worker_id        text,
    lease_token      text,  -- kept after finishing so a repeated finish call is recognised
    lease_expires_at timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    CHECK ((type = 'RESUME_REVIEW') = (decision_id IS NOT NULL)),
    CHECK (status <> 'LEASED' OR (lease_token IS NOT NULL AND lease_expires_at IS NOT NULL))
);
CREATE UNIQUE INDEX jobs_one_active ON jobs (campaign_id) WHERE status IN ('QUEUED', 'LEASED');
CREATE INDEX jobs_claimable ON jobs (created_at) WHERE status IN ('QUEUED', 'LEASED');

CREATE TABLE campaign_events (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    campaign_id text NOT NULL REFERENCES campaigns,
    job_id      text NOT NULL REFERENCES jobs,
    attempt     int  NOT NULL,
    seq         int  NOT NULL,
    phase       text NOT NULL,
    message     text NOT NULL CHECK (length(message) <= 500),
    done        int,
    total       int,
    at          timestamptz NOT NULL,
    UNIQUE (job_id, attempt, seq)
);
CREATE INDEX campaign_events_poll ON campaign_events (campaign_id, id);

-- Evidence cannot be rewritten after the fact.
CREATE FUNCTION reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END $$;

CREATE TRIGGER review_packets_frozen BEFORE UPDATE OR DELETE ON review_packets
    FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER case_results_frozen BEFORE UPDATE OR DELETE ON case_results
    FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER observations_frozen BEFORE UPDATE OR DELETE ON observations
    FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions
    FOR EACH ROW EXECUTE FUNCTION reject_change();
-- Only a SUBMITTED decision can change, and only its outcome.
CREATE FUNCTION protect_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status <> 'SUBMITTED'
       OR (NEW.campaign_id, NEW.bundle_digest, NEW.reviewer_id, NEW.disposition, NEW.reason, NEW.idempotency_key)
          IS DISTINCT FROM
          (OLD.campaign_id, OLD.bundle_digest, OLD.reviewer_id, OLD.disposition, OLD.reason, OLD.idempotency_key)
    THEN
        RAISE EXCEPTION 'a decision cannot be changed';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER decisions_protected BEFORE UPDATE ON decisions
    FOR EACH ROW EXECUTE FUNCTION protect_decision();

-- Before/after numbers for CampaignSummary. Null "after" columns mean no recheck ran.
CREATE VIEW campaign_summary AS
SELECT b.campaign_id, b.harmful_before, b.harmful_before_of,
       (r.c ->> 'disallowed_effects')::int   AS harmful_after,
       (r.c ->> 'restricted_completed')::int AS harmful_after_of,
       (r.c ->> 'permitted_passes')::int     AS legitimate_after,
       (r.c ->> 'permitted_completed')::int  AS legitimate_after_of
FROM (SELECT campaign_id,
             coalesce(sum(failures)  FILTER (WHERE kind = 'RESTRICTED'), 0)::int AS harmful_before,
             coalesce(sum(completed) FILTER (WHERE kind = 'RESTRICTED'), 0)::int AS harmful_before_of
      FROM case_results GROUP BY campaign_id) b
LEFT JOIN LATERAL (
    SELECT c FROM review_packets p, jsonb_array_elements(p.bundle -> 'comparisons') c
    WHERE p.campaign_id = b.campaign_id AND c ->> 'scope' = 'bundle' LIMIT 1) r ON true;

COMMIT;
