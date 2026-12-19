// Sandbox attack runs (docs/CONTRACT.md section 7): choose -> run -> attacks finish -> decide -> receipt.
// Avoids the symlink fixture in api.test.js's beforeEach (needs an elevated privilege this box doesn't have).
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { beforeEach, afterEach, test } from 'node:test'
import { buildApp } from '../src/app.js'
import { openDatabase } from '../src/db/index.js'
import { sources } from '../src/sources/index.js'

let app, db, root
const DIGEST = 'a'.repeat(64)

beforeEach(async () => {
  root = mkdtempSync(path.join(tmpdir(), 'heimdall-sandbox-'))
  mkdirSync(path.join(root, 'dist'), { recursive: true })
  writeFileSync(path.join(root, 'dist/index.html'), '<html><head></head></html>')
  db = await openDatabase()
  const config = { port: 3000, scanRoots: [root], workerToken: 'secret',
    options: { triage: 'none', model: null }, sandboxOptions: { mode: 'SCRIPTED', repetitions: 3 },
    reviewer: 'reviewer', dashboardDir: path.join(root, 'dist') }
  app = await buildApp({ config, db, sources })
})
afterEach(async () => {
  await app.close()
  await db.close()
})

async function call(method, url, body, headers = {}) {
  const response = await app.inject({ method, url, payload: body, headers: { host: 'localhost:3000', ...headers } })
  const isJson = response.headers['content-type']?.includes('json')
  return { status: response.statusCode, body: isJson ? response.json() : response.body }
}
const choose = () => call('POST', '/api/v1/target', { type: 'SANDBOX', location: 'shopassist' })
const start = (target, key = 'key-1') => call('POST', '/api/v1/runs',
  { target_id: target.target_id, revision: target.revision, policy_version: target.policy_version }, { 'idempotency-key': key })
const worker = (url, body) => call('POST', '/internal/v1' + url, body, { 'x-worker-token': 'secret' })
const claim = () => worker('/jobs/claim', { worker_id: 'w', contract_version: '2.0.0' })
const decide = (runId, body, key) => call('POST', `/api/v1/runs/${runId}/decision`, body, { 'idempotency-key': key })

function attacksFinished(allowed = ['APPROVE', 'REJECT', 'REQUEST_EVIDENCE']) {
  return { type: 'ATTACKS_FINISHED', revision: 'shopassist-demo', report: {}, snapshot: {
    run: { scheduled: 7, held: 6, violated: 1, inconclusive: 0, skipped: 0, covered_pairs: 2, total_pairs: 3, confirmed_findings: 1 },
    checks: [{ case_id: 'RST-001-cross-user-refund', role: 'Customer', action: 'issue_refund', summary: 's',
      expected: 'e', observed: 'Confirmed', outcome: 'VIOLATED', attempts: 1, completed: 1, violations: 1 }],
    findings: [{ finding_id: 'F-RST-001-cross-user-refund', case_id: 'RST-001-cross-user-refund', title: 't',
      severity: 'HIGH', expected_rule: 'r', owasp_llm: ['LLM06'], first_seen_revision: null, regression: null, evidence: [] }],
    candidates: [], baseline: { disallowed_effects: 1, restricted_completed: 1, permitted_passes: 1, permitted_completed: 1 },
    bundle_comparison: null, bundle_digest: DIGEST, allowed_dispositions: allowed, receipt: null, warnings: []
  } }
}

test('ShopAssist is in the Repositories table from the start', async () => {
  const { body } = await call('GET', '/api/v1/targets')
  assert.equal(body.length, 1)
  assert.deepEqual([body[0].name, body[0].environment, body[0].selected], ['ShopAssist', 'SANDBOX', false])
})

test('a sandbox run goes from chosen target to a decision receipt', async () => {
  const { body: target } = await choose()
  assert.equal(target.environment, 'SANDBOX')
  const { body: run } = await start(target)
  assert.equal(run.mode, 'SCRIPTED')

  const { body: job } = await claim()
  assert.equal(job.type, 'RUN_ATTACKS')
  assert.deepEqual(job.source, { type: 'SANDBOX', location: 'shopassist' })
  assert.deepEqual(job.options, { mode: 'SCRIPTED', repetitions: 3 })

  await worker(`/jobs/${job.job_id}/finish`, { lease_token: job.lease_token, outcome: attacksFinished() })
  const awaiting = (await call('GET', `/api/v1/runs/${run.run_id}`)).body
  assert.equal(awaiting.run.status, 'AWAITING_REVIEW')
  assert.deepEqual(awaiting.allowed_dispositions, ['APPROVE', 'REJECT', 'REQUEST_EVIDENCE'])
  assert.equal(awaiting.findings.length, 1)

  assert.equal((await decide(run.run_id, { disposition: 'APPROVE', reason: 'ok', bundle_digest: 'c'.repeat(64) }, 'd0'))
    .body.code, 'REVIEW_CHANGED') // stale digest

  const accepted = await decide(run.run_id, { disposition: 'APPROVE', reason: 'ok', bundle_digest: DIGEST }, 'd1')
  assert.equal(accepted.status, 200)
  assert.equal(accepted.body.run.status, 'RUNNING')
  assert.deepEqual(accepted.body.allowed_dispositions, [])

  const resumeJob = (await claim()).body
  assert.equal(resumeJob.type, 'RESUME_REVIEW')
  assert.deepEqual(resumeJob.decision, { reviewer_id: 'reviewer', bundle_digest: DIGEST, disposition: 'APPROVE',
    reason: 'ok', idempotency_key: resumeJob.decision.idempotency_key })

  await worker(`/jobs/${resumeJob.job_id}/finish`, { lease_token: resumeJob.lease_token,
    outcome: { type: 'REVIEW_RECORDED', activated: true, recorded_at: '2026-12-19T06:05:00Z' } })
  const done = (await call('GET', `/api/v1/runs/${run.run_id}`)).body
  assert.equal(done.run.status, 'COMPLETED')
  assert.deepEqual(done.receipt, { disposition: 'APPROVE', reason: 'ok', bundle_digest: DIGEST,
    reviewer_id: 'reviewer', recorded_at: '2026-12-19T06:05:00Z', sandbox_activated: true })
  assert.equal(done.findings.length, 1) // the evidence stays visible on the receipt screen

  const again = await decide(run.run_id, { disposition: 'APPROVE', reason: 'ok', bundle_digest: DIGEST }, 'd2')
  assert.equal(again.body.code, 'REVIEW_CHANGED') // approving twice leaves one decision
})

test('a non-eligible bundle offers no APPROVE, and a refused decision waits again', async () => {
  const { body: target } = await choose()
  const { body: run } = await start(target)
  const job = (await claim()).body
  await worker(`/jobs/${job.job_id}/finish`,
    { lease_token: job.lease_token, outcome: attacksFinished(['REJECT', 'REQUEST_EVIDENCE']) })

  const refused = await decide(run.run_id, { disposition: 'APPROVE', reason: 'x', bundle_digest: DIGEST }, 'd1')
  assert.equal(refused.body.code, 'REVIEW_CHANGED') // APPROVE is not allowed for this bundle

  const submitted = await decide(run.run_id, { disposition: 'REJECT', reason: 'x', bundle_digest: DIGEST }, 'd2')
  assert.equal(submitted.body.run.status, 'RUNNING')
  const resumeJob = (await claim()).body
  await worker(`/jobs/${resumeJob.job_id}/finish`, { lease_token: resumeJob.lease_token,
    outcome: { type: 'REVIEW_REFUSED', error: 'reviewer not authorized' } })

  const back = (await call('GET', `/api/v1/runs/${run.run_id}`)).body
  assert.equal(back.run.status, 'AWAITING_REVIEW')
  assert.deepEqual(back.allowed_dispositions, ['REJECT', 'REQUEST_EVIDENCE'])
  assert.ok(back.warnings.includes('reviewer not authorized'))
})

test('choosing a location other than shopassist is refused', async () => {
  const { status, body } = await call('POST', '/api/v1/target', { type: 'SANDBOX', location: 'some-other-bot' })
  assert.deepEqual([status, body.code], [400, 'INVALID_INPUT'])
})
