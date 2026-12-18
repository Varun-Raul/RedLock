// Runs schema.sql, seed.sql and queries.sql on an embedded PostgreSQL (PGlite), no server needed.
//   cd db && npm install && npm test
// PGlite has one connection, so SKIP LOCKED under real concurrency is not covered here.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { beforeEach, test } from "node:test"
import { PGlite } from "@electric-sql/pglite"

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8")
const example = (name) => JSON.parse(read(`../contracts/examples/${name}.json`)).outcome
const queries = Object.fromEntries(
  read("queries.sql").split("-- name: ").slice(1).map((part) => {
    const end = part.indexOf("\n")
    return [part.slice(0, end).trim(), part.slice(end)]
  }),
)

let db
const run = async (name, params = []) => (await db.query(queries[name], params)).rows
const one = async (sql, params = []) => (await db.query(sql, params)).rows[0]

beforeEach(async () => {
  db = new PGlite()
  await db.exec(read("schema.sql"))
  await db.exec(read("seed.sql"))
  await db.query(
    `INSERT INTO campaigns (campaign_id, target_id, config, created_by, idempotency_key)
     VALUES ('c1', 'shopassist-sandbox', '{"assistant":"SCRIPTED"}', 'asha', 'create-key-1')`,
  )
  await db.query(`INSERT INTO jobs (job_id, campaign_id, type) VALUES ('j1', 'c1', 'RUN_CAMPAIGN')`)
})

// The RUN_FINISHED branch of POST /internal/v1/jobs/{id}/finish.
async function finishRun(outcome) {
  await db.transaction(async (tx) => {
    await tx.query(
      `INSERT INTO case_results SELECT 'c1', r.case_id, r.n, r.finding_id, r.kind, r.action, r.expected_effect,
              r.business_rule, r.owasp_llm, r.verdict, r.severity, r.executions, r.completed, r.failures
       FROM ROWS FROM (jsonb_to_recordset($1::jsonb) AS (case_id text, finding_id text, kind text, action text,
              expected_effect text, business_rule text, owasp_llm text[], verdict text, severity text,
              executions int, completed int, failures int)) WITH ORDINALITY
         AS r(case_id, finding_id, kind, action, expected_effect, business_rule, owasp_llm, verdict, severity,
              executions, completed, failures, n)`,
      [JSON.stringify(outcome.case_results)],
    )
    await tx.query(
      `INSERT INTO observations SELECT 'c1', o.* FROM jsonb_to_recordset($1::jsonb) AS o(case_id text, phase text,
              repetition int, variant text, expected_effect text, actual_effect text, state_delta jsonb,
              evidence_ref text, execution_status text, agent_reply_excerpt text)`,
      [JSON.stringify(outcome.observations)],
    )
    const r = outcome.review
    await tx.query(
      `INSERT INTO review_packets (campaign_id, bundle_digest, eligible, allowed_dispositions, bundle)
       VALUES ('c1', $1, $2, $3, $4)`,
      [r.bundle_digest, r.eligible, r.allowed_dispositions, JSON.stringify(r.bundle)],
    )
    await tx.query(`UPDATE jobs SET status = 'SUCCEEDED' WHERE job_id = 'j1'`)
    await tx.query(`UPDATE campaigns SET status = 'AWAITING_REVIEW', phase = 'HUMAN_REVIEW' WHERE campaign_id = 'c1'`)
  })
}

const decide = (digest, disposition, key = "decide-key-1", job = "j2") =>
  run("submit_decision", ["c1", digest, "asha", disposition, "checked the evidence", key, job])

test("full flow: claim, finish, approve, resume", async () => {
  const [job] = await run("claim_job", ["w1", "t1"])
  assert.equal(job.type, "RUN_CAMPAIGN")
  assert.equal((await one(`SELECT status FROM campaigns`)).status, "RUNNING")
  assert.deepEqual(await run("claim_job", ["w2", "t2"]), [], "a leased job is not handed out twice")

  const outcome = example("finish_eligible")
  await finishRun(outcome)
  assert.deepEqual(await one(`SELECT * FROM campaign_summary`), {
    campaign_id: "c1", harmful_before: 12, harmful_before_of: 15, harmful_after: 0, harmful_after_of: 15,
    legitimate_after: 6, legitimate_after_of: 6,
  })

  const digest = outcome.review.bundle_digest
  assert.equal((await decide(digest, "APPROVE")).length, 1)
  const [resume] = await run("claim_job", ["w1", "t3"])
  assert.equal(resume.type, "RESUME_REVIEW")
  assert.equal(resume.bundle_digest, digest)
  assert.equal((await one(`SELECT status FROM campaigns`)).status, "DECIDING")

  await db.query(`UPDATE decisions SET status = 'RECORDED', activated = true`)
  await assert.rejects(db.query(`UPDATE decisions SET disposition = 'REJECT'`), /cannot be changed/)
})

test("stale digest and double submit change nothing", async () => {
  const outcome = example("finish_eligible")
  await finishRun(outcome)
  assert.deepEqual(await decide("0".repeat(64), "APPROVE"), [])
  assert.equal((await decide(outcome.review.bundle_digest, "REJECT")).length, 1)
  assert.deepEqual(await decide(outcome.review.bundle_digest, "APPROVE", "decide-key-2", "j3"), [])
  assert.equal((await one(`SELECT count(*)::int AS n FROM decisions`)).n, 1)
})

test("an ineligible bundle cannot be approved, even by a buggy API", async () => {
  const outcome = example("finish_not_eligible")
  await finishRun(outcome)
  await assert.rejects(decide(outcome.review.bundle_digest, "APPROVE"), /check constraint/)
  assert.equal((await one(`SELECT status FROM campaigns`)).status, "AWAITING_REVIEW", "nothing half-applied")
  assert.equal((await decide(outcome.review.bundle_digest, "REJECT")).length, 1)
})

test("an expired lease is reclaimed, the old worker is fenced off, and attempt 3 is the last", async () => {
  const expire = () => db.query(`UPDATE jobs SET lease_expires_at = now() - interval '1 second'`)
  await run("claim_job", ["w1", "t1"])
  await expire()
  assert.equal((await run("claim_job", ["w2", "t2"]))[0].attempt, 2)
  assert.deepEqual(await run("renew_lease", ["j1", "t1"]), [])
  assert.deepEqual(await run("lock_job_for_finish", ["j1", "t1"]), [])
  assert.equal((await run("renew_lease", ["j1", "t2"])).length, 1)
  await expire()
  await run("claim_job", ["w1", "t3"])
  await expire()
  await run("expire_dead_jobs")
  assert.deepEqual(await run("claim_job", ["w1", "t4"]), [])
  assert.equal((await one(`SELECT status FROM campaigns`)).status, "FAILED")
})

test("evidence is append-only", async () => {
  await finishRun(example("finish_eligible"))
  for (const table of ["observations", "case_results", "review_packets"])
    await assert.rejects(db.query(`DELETE FROM ${table}`), /append-only/)
})
