import { createHash, randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { conflict, notFound } from './errors.js'
import { pendingChecksFor, policyFor } from './rules.js'

const MAX_ATTEMPTS = 3
const LEASE = "now() + interval '60 seconds'"
const iso = time => time && new Date(time).toISOString()

export const targetId = (type, location, name) => {
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40)
  return `tgt-${slug}-${createHash('sha256').update(`${type}:${location}`).digest('hex').slice(0, 8)}`
}

const toTarget = row => ({
  target_id: row.target_id, name: row.name, environment: row.environment, revision: row.revision,
  ...policyFor(row.environment), source: { type: row.source_type, location: row.location }
})

// Counts come from the connector. Until then they are zero. Defaults differ for a sandbox run (7
// cases, 3 actions) vs a scan (6 checks, 4 action pairs) - see docs/CONTRACT.md section 4.
const toRun = row => {
  const d = row.mode === 'SCRIPTED' ? { scheduled: 7, total_pairs: 3 } : { scheduled: 6, total_pairs: 4 }
  return { run_id: row.run_id, target_id: row.target_id, revision: row.revision, policy_version: row.policy_version,
    created_at: iso(row.created_at), finished_at: iso(row.finished_at), status: row.status, phase: row.phase,
    mode: row.mode, held: 0, violated: 0, inconclusive: 0, skipped: 0, covered_pairs: 0, confirmed_findings: 0,
    critical_regressions: null, ...d, ...row.counts }
}

const COUNTS = ['scheduled', 'held', 'violated', 'inconclusive', 'skipped', 'covered_pairs', 'total_pairs', 'confirmed_findings']
const pick = run => Object.fromEntries(COUNTS.filter(key => run && key in run).map(key => [key, run[key]]))

// A run with a stored result (a scan, or a sandbox run that reached human review) always shows it.
// allowed_dispositions is only ever non-empty while a decision is actually awaited (contract section 7's table).
function toSnapshot(row) {
  const run = toRun({ ...row, counts: pick(row.snapshot?.run) })
  if (row.snapshot) {
    const allowed = row.status === 'AWAITING_REVIEW' ? (row.snapshot.allowed_dispositions || []) : []
    const warnings = row.status === 'FAILED' ? [...(row.snapshot.warnings || []), row.error] : (row.snapshot.warnings || [])
    return { ...row.snapshot, run, allowed_dispositions: allowed, warnings }
  }
  const warnings = []
  if (row.status === 'FAILED') warnings.push(row.error)
  if (row.status === 'QUEUED') warnings.push('Waiting for the scanner. If nothing happens, start it with: python -m heimdall worker')
  const checks = pendingChecksFor(row.mode === 'SCRIPTED' ? 'SANDBOX' : 'LOCAL')
  if (row.status === 'FAILED') {
    run.inconclusive = checks.length
    for (const check of checks) Object.assign(check, { outcome: 'INCONCLUSIVE', observed: 'The scan did not finish' })
  }
  return { run, checks, findings: [], candidates: [], baseline: null, bundle_comparison: null,
    bundle_digest: null, allowed_dispositions: [], receipt: null, warnings }
}

export function createStore(db) {
  // Two simultaneous requests can collide on a unique index. The second try sees what the first one stored.
  async function transaction(work) {
    try {
      return await db.transaction(work)
    } catch (error) {
      if (error.code !== '23505') throw error
      return db.transaction(work)
    }
  }

  async function selectedTarget(query = db.query) {
    const [row] = await query('SELECT * FROM heimdall.targets WHERE selected')
    if (!row) throw notFound('No folder or repository chosen yet.')
    return row
  }

  async function leasedJob(query, jobId, token) {
    const [job] = await query('SELECT * FROM heimdall.jobs WHERE job_id = $1 FOR UPDATE', [jobId])
    if (!job) throw notFound('Unknown job.')
    if (job.lease_token !== token) throw conflict('LEASE_LOST', 'Another connector has this job.')
    return job
  }

  const failRun = (query, runId, error) => query(
    `UPDATE heimdall.runs SET status = 'FAILED', phase = 'DONE', finished_at = now(), error = $2 WHERE run_id = $1`, [runId, error])

  async function ensureSandboxTarget() {
    const id = targetId('SANDBOX', 'shopassist', 'ShopAssist')
    await db.query(
      `INSERT INTO heimdall.targets (target_id, name, environment, source_type, location, revision, selected)
       VALUES ($1, 'ShopAssist', 'SANDBOX', 'SANDBOX', 'shopassist', 'shopassist-demo', false)
       ON CONFLICT (target_id) DO NOTHING`, [id])
  }

  return {
    ensureSandboxTarget,
    target: async () => toTarget(await selectedTarget()),

    async targets() {
      const rows = await db.query(
        `SELECT t.*, (SELECT count(*)::int FROM heimdall.runs WHERE target_id = t.target_id) AS run_count,
                r.run_id, r.status, r.created_at, r.snapshot->'run'->'confirmed_findings' AS found
         FROM heimdall.targets t
         LEFT JOIN LATERAL (SELECT * FROM heimdall.runs WHERE target_id = t.target_id
                            ORDER BY created_at DESC LIMIT 1) r ON true
         WHERE NOT t.hidden
         ORDER BY r.created_at DESC NULLS FIRST, t.name`)
      return rows.map(row => ({
        target_id: row.target_id, name: row.name, environment: row.environment,
        source: { type: row.source_type, location: row.location }, selected: row.selected, runs: row.run_count,
        last_run: row.run_id && { run_id: row.run_id, status: row.status, created_at: iso(row.created_at),
          confirmed_findings: row.status === 'COMPLETED' ? row.found : null }
      }))
    },

    selectTarget: (type, environment, { location, name, revision }) => transaction(async query => {
      const id = targetId(type, location, name)
      await query('UPDATE heimdall.targets SET selected = false WHERE selected')
      const [row] = await query(
        `INSERT INTO heimdall.targets (target_id, name, environment, source_type, location, revision, selected)
         VALUES ($1, $2, $3, $4, $5, $6, true)
         ON CONFLICT (target_id) DO UPDATE SET selected = true, hidden = false, revision = excluded.revision RETURNING *`,
        [id, name, environment, type, location, revision])
      return toTarget(row)
    }),

    async runs() {
      const rows = await db.query(
        `SELECT r.*, r.snapshot->'run' AS counts FROM heimdall.runs r JOIN heimdall.targets t USING (target_id)
         WHERE t.selected ORDER BY r.created_at DESC LIMIT 20`)
      return rows.map(row => toRun({ ...row, counts: pick(row.counts) }))
    },

    async snapshot(runId) {
      const [row] = await db.query('SELECT * FROM heimdall.runs WHERE run_id = $1', [runId])
      if (!row) throw notFound('Run unavailable. Return to Overview.')
      return toSnapshot(row)
    },

    async startRun(input, key) {
      try {
        return await transaction(async query => {
          const [earlier] = await query('SELECT * FROM heimdall.runs WHERE idempotency_key = $1', [key])
          if (earlier) {
            if (!isDeepStrictEqual(earlier.request, input)) throw conflict('KEY_REUSED', 'This request was already used for another run.')
            return toRun({ ...earlier, status: 'QUEUED', phase: null, finished_at: null })
          }
          const target = await selectedTarget(query)
          const { policy_version } = policyFor(target.environment)
          if (input.target_id !== target.target_id || input.policy_version !== policy_version)
            throw conflict('TARGET_CHANGED', 'The chosen folder or repository changed. Refresh and try again.')
          const runId = `run-${randomUUID().slice(0, 13)}`
          const mode = target.environment === 'SANDBOX' ? 'SCRIPTED' : 'CODE_SCAN'
          const [row] = await query(
            `INSERT INTO heimdall.runs (run_id, target_id, revision, mode, policy_version, idempotency_key, request)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
            [runId, target.target_id, target.revision, mode, policy_version, key, JSON.stringify(input)])
          await query('INSERT INTO heimdall.jobs (job_id, run_id, kind) VALUES ($1, $2, $3)', [`job-${randomUUID()}`, runId, 'RUN'])
          return toRun(row)
        })
      } catch (error) {
        if (error.code === '23505' && error.constraint === 'one_active_run')
          throw conflict('RUN_ACTIVE', 'The last run is still going or waiting for a decision.')
        throw error
      }
    },

    claim: (scanOptions, sandboxOptions) => db.transaction(async query => {
      const dead = await query(
        `UPDATE heimdall.jobs SET status = 'DONE'
         WHERE status = 'LEASED' AND lease_expires_at < now() AND attempt >= ${MAX_ATTEMPTS} RETURNING run_id`)
      for (const { run_id } of dead) await failRun(query, run_id, `The scanner stopped ${MAX_ATTEMPTS} times without finishing.`)
      const [job] = await query(
        `UPDATE heimdall.jobs SET status = 'LEASED', attempt = attempt + 1, lease_token = $1, lease_expires_at = ${LEASE}
         WHERE job_id = (SELECT job_id FROM heimdall.jobs
                         WHERE status = 'QUEUED' OR (status = 'LEASED' AND lease_expires_at < now())
                         ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING *`, [randomUUID()])
      if (!job) return null
      const common = { job_id: job.job_id, run_id: job.run_id, attempt: job.attempt,
        lease_token: job.lease_token, lease_expires_at: iso(job.lease_expires_at) }
      if (job.kind === 'RESUME') return { type: 'RESUME_REVIEW', ...common, decision: job.payload }
      const [target] = await query(
        `UPDATE heimdall.runs r SET status = 'RUNNING', phase = 'PREPARE' FROM heimdall.targets t
         WHERE r.run_id = $1 AND t.target_id = r.target_id RETURNING t.source_type, t.location, t.environment`, [job.run_id])
      return target.environment === 'SANDBOX'
        ? { type: 'RUN_ATTACKS', ...common, source: { type: 'SANDBOX', location: target.location }, options: sandboxOptions }
        : { type: 'SCAN_TARGET', ...common, source: { type: target.source_type, location: target.location }, options: scanOptions }
    }),

    progress: (jobId, token, events) => db.transaction(async query => {
      const job = await leasedJob(query, jobId, token)
      if (job.status !== 'LEASED') throw conflict('LEASE_LOST', 'This job has already finished.')
      const [{ lease_expires_at }] = await query(
        `UPDATE heimdall.jobs SET lease_expires_at = ${LEASE} WHERE job_id = $1 RETURNING lease_expires_at`, [jobId])
      if (events.length) await query('UPDATE heimdall.runs SET phase = $2 WHERE run_id = $1', [job.run_id, events.at(-1).phase])
      return { lease_expires_at: iso(lease_expires_at) }
    }),

    finish: (jobId, token, outcome) => db.transaction(async query => {
      const job = await leasedJob(query, jobId, token)
      if (job.status === 'DONE') return // Repeated call: the first result stands.
      await query("UPDATE heimdall.jobs SET status = 'DONE' WHERE job_id = $1", [jobId])
      if (outcome.type === 'JOB_FAILED') return void await failRun(query, job.run_id, outcome.error)
      if (outcome.type === 'SCAN_FINISHED' || outcome.type === 'ATTACKS_FINISHED') {
        const status = outcome.type === 'SCAN_FINISHED' ? 'COMPLETED' : 'AWAITING_REVIEW'
        const phase = outcome.type === 'SCAN_FINISHED' ? 'DONE' : 'HUMAN_REVIEW'
        const finishedAt = outcome.type === 'SCAN_FINISHED' ? 'now()' : 'finished_at'
        return void await query(
          `UPDATE heimdall.runs SET status = $2, phase = $3, finished_at = ${finishedAt}, revision = $4, snapshot = $5, report = $6
           WHERE run_id = $1`,
          [job.run_id, status, phase, outcome.revision, JSON.stringify(outcome.snapshot), JSON.stringify(outcome.report)])
      }
      if (outcome.type === 'REVIEW_REFUSED') {
        const [run] = await query('SELECT snapshot FROM heimdall.runs WHERE run_id = $1', [job.run_id])
        const snapshot = { ...run.snapshot, warnings: [...(run.snapshot.warnings || []), outcome.error] }
        return void await query(
          `UPDATE heimdall.runs SET status = 'AWAITING_REVIEW', phase = 'HUMAN_REVIEW', snapshot = $2 WHERE run_id = $1`,
          [job.run_id, JSON.stringify(snapshot)])
      }
      if (outcome.type === 'REVIEW_RECORDED') {
        const decision = job.payload
        const [run] = await query('SELECT snapshot FROM heimdall.runs WHERE run_id = $1', [job.run_id])
        const receipt = { disposition: decision.disposition, reason: decision.reason, bundle_digest: decision.bundle_digest,
          reviewer_id: decision.reviewer_id, recorded_at: outcome.recorded_at, sandbox_activated: !!outcome.activated }
        const snapshot = { ...run.snapshot, allowed_dispositions: [], receipt }
        return void await query(
          `UPDATE heimdall.runs SET status = 'COMPLETED', phase = 'DONE', finished_at = now(), snapshot = $2 WHERE run_id = $1`,
          [job.run_id, JSON.stringify(snapshot)])
      }
    }),

    // The single human checkpoint for a sandbox run (contract section 7). reviewerId never comes from the body.
    decision: (runId, body, reviewerId) => transaction(async query => {
      const [run] = await query('SELECT * FROM heimdall.runs WHERE run_id = $1 FOR UPDATE', [runId])
      if (!run) throw notFound('Run unavailable. Return to Overview.')
      const snap = run.snapshot || {}
      if (run.status !== 'AWAITING_REVIEW' || snap.bundle_digest !== body.bundle_digest ||
          !(snap.allowed_dispositions || []).includes(body.disposition))
        throw conflict('REVIEW_CHANGED', 'This run has nothing to approve.')
      const idempotencyKey = `${runId}:${reviewerId}:${body.bundle_digest.slice(0, 16)}`
      const decision = { reviewer_id: reviewerId, bundle_digest: body.bundle_digest, disposition: body.disposition,
        reason: body.reason, idempotency_key: idempotencyKey }
      await query(
        `INSERT INTO heimdall.decisions (idempotency_key, run_id, bundle_digest, reviewer_id, disposition, reason)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (run_id, bundle_digest) DO NOTHING`,
        [idempotencyKey, runId, body.bundle_digest, reviewerId, body.disposition, body.reason])
      await query(`UPDATE heimdall.runs SET status = 'RUNNING' WHERE run_id = $1`, [runId])
      await query('INSERT INTO heimdall.jobs (job_id, run_id, kind, payload) VALUES ($1, $2, $3, $4)',
        [`job-${randomUUID()}`, runId, 'RESUME', JSON.stringify(decision)])
      return toSnapshot({ ...run, status: 'RUNNING' })
    })
  }
}
