-- The queries where getting the locking wrong would hurt. db/schema.test.mjs runs each one.
-- Named with "-- name:" so they can be copied into the Node API or loaded as they are.

-- name: expire_dead_jobs
-- Run before every claim. A job whose third lease expired is given up, and so is its campaign.
WITH dead AS (
    UPDATE jobs SET status = 'FAILED'
    WHERE status = 'LEASED' AND lease_expires_at < now() AND attempt >= 3
    RETURNING campaign_id
)
UPDATE campaigns c SET status = 'FAILED', phase = 'FAILED', finished_at = now(),
       error = 'The worker stopped responding three times.'
FROM dead WHERE c.campaign_id = dead.campaign_id;

-- name: claim_job
-- $1 worker_id, $2 new random lease token
WITH next AS (
    SELECT job_id FROM jobs
    WHERE status = 'QUEUED' OR (status = 'LEASED' AND lease_expires_at < now() AND attempt < 3)
    ORDER BY created_at
    FOR UPDATE SKIP LOCKED
    LIMIT 1
), leased AS (
    UPDATE jobs j SET status = 'LEASED', attempt = attempt + 1, worker_id = $1, lease_token = $2,
           lease_expires_at = now() + interval '60 seconds'
    FROM next WHERE j.job_id = next.job_id
    RETURNING j.*
), started AS (
    UPDATE campaigns c SET status = 'RUNNING' FROM leased
    WHERE c.campaign_id = leased.campaign_id AND leased.type = 'RUN_CAMPAIGN'
)
SELECT l.job_id, l.type, l.attempt, l.lease_token, l.lease_expires_at, c.campaign_id, c.target_id, c.config,
       d.reviewer_id, d.bundle_digest, d.disposition, d.reason, d.idempotency_key
FROM leased l JOIN campaigns c USING (campaign_id) LEFT JOIN decisions d USING (decision_id);

-- name: renew_lease
-- $1 job_id, $2 lease token. No row means LEASE_LOST.
UPDATE jobs SET lease_expires_at = now() + interval '60 seconds'
WHERE job_id = $1 AND lease_token = $2 AND status = 'LEASED'
RETURNING campaign_id, attempt, lease_expires_at;

-- name: lock_job_for_finish
-- $1 job_id, $2 lease token. First statement of the finish transaction.
-- No row: LEASE_LOST. status SUCCEEDED or FAILED: a repeated call, return 204 and change nothing.
SELECT campaign_id, decision_id, type, status FROM jobs
WHERE job_id = $1 AND lease_token = $2
FOR UPDATE;

-- name: submit_decision
-- $1 campaign_id, $2 digest, $3 reviewer_id, $4 disposition, $5 reason, $6 idempotency key, $7 new job_id
-- Moves AWAITING_REVIEW -> DECIDING and queues the resume job in one statement.
-- No row: look up the campaign to choose between NOT_AWAITING_REVIEW and STALE_BUNDLE.
WITH moved AS (
    UPDATE campaigns c SET status = 'DECIDING'
    FROM review_packets p
    WHERE c.campaign_id = $1 AND c.status = 'AWAITING_REVIEW'
      AND p.campaign_id = c.campaign_id AND p.bundle_digest = $2
    RETURNING c.campaign_id, p.bundle_digest, p.eligible
), decided AS (
    INSERT INTO decisions (campaign_id, bundle_digest, bundle_eligible, reviewer_id, disposition, reason, idempotency_key)
    SELECT campaign_id, bundle_digest, eligible, $3, $4, $5, $6 FROM moved
    RETURNING *
), queued AS (
    INSERT INTO jobs (job_id, campaign_id, type, decision_id)
    SELECT $7, campaign_id, 'RESUME_REVIEW', decision_id FROM decided
)
SELECT * FROM decided;
