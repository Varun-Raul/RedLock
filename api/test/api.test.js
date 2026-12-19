import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { beforeEach, afterEach, test } from 'node:test'
import { buildApp } from '../src/app.js'
import { openDatabase } from '../src/db/index.js'
import { sources } from '../src/sources/index.js'

const sample = JSON.parse(readFileSync(new URL('../../docs/sample-scan-report.json', import.meta.url)))
let app, db, root

beforeEach(async () => {
  root = mkdtempSync(path.join(tmpdir(), 'heimdall-api-'))
  for (const dir of ['allowed/app', 'allowed/other', 'outside', 'dist/assets']) mkdirSync(path.join(root, dir), { recursive: true })
  writeFileSync(path.join(root, 'dist/index.html'), '<html><head><title>x</title></head></html>')
  writeFileSync(path.join(root, 'dist/assets/app.js'), 'ok')
  symlinkSync(path.join(root, 'outside'), path.join(root, 'allowed/link'))
  db = await openDatabase()
  const config = { port: 3000, scanRoots: [path.join(root, 'allowed')], workerToken: 'secret', options: { triage: 'none', model: null },
    dashboardDir: path.join(root, 'dist') }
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
const choose = (name = 'app') => call('POST', '/api/v1/target', { type: 'FOLDER', location: path.join(root, 'allowed', name) })
const start = (target, key = 'key-1') => call('POST', '/api/v1/runs',
  { target_id: target.target_id, revision: target.revision, policy_version: target.policy_version }, { 'idempotency-key': key })
const worker = (url, body) => call('POST', '/internal/v1' + url, body, { 'x-worker-token': 'secret' })
const claim = () => worker('/jobs/claim', { worker_id: 'w', contract_version: '2.0.0' })
const finished = { type: 'SCAN_FINISHED', revision: 'abc1234', snapshot: sample.Snapshot, report: { tool: 'heimdall' } }
const expireLease = () => db.query("UPDATE heimdall.jobs SET lease_expires_at = now() - interval '1 second'")

test('a scan goes from chosen folder to finished snapshot', async () => {
  assert.equal((await call('GET', '/api/v1/target')).status, 404)
  assert.deepEqual((await call('GET', '/api/v1/runs')).body, [])
  const { body: target } = await choose()
  assert.deepEqual(Object.keys(target).sort(), Object.keys(sample.Target).sort())
  for (const key of ['policy_version', 'roles', 'actions', 'permissions', 'active_rules']) assert.deepEqual(target[key], sample.Target[key])
  assert.equal((await choose()).body.target_id, target.target_id)

  const { status, body: run } = await start(target)
  assert.equal(status, 201)
  assert.deepEqual(Object.keys(run).sort(), Object.keys(sample.Run).sort())
  const queued = (await call('GET', `/api/v1/runs/${run.run_id}`)).body
  assert.deepEqual(Object.keys(queued).sort(), Object.keys(sample.Snapshot).sort())
  assert.ok(queued.checks.every(check => check.outcome === 'PENDING' && check.observed === null))

  const { body: job } = await claim()
  assert.deepEqual(job.source, target.source)
  assert.equal((await claim()).status, 204)
  const event = { seq: 1, phase: 'SCAN', message: 'Running', done: 0, total: 6, at: '2026-12-19T06:00:00Z' }
  assert.equal((await worker(`/jobs/${job.job_id}/events`, { lease_token: job.lease_token, events: [event] })).status, 200)
  assert.equal((await call('GET', `/api/v1/runs/${run.run_id}`)).body.run.phase, 'SCAN')

  const result = { lease_token: job.lease_token, outcome: finished }
  assert.equal((await worker(`/jobs/${job.job_id}/finish`, result)).status, 204)
  assert.equal((await worker(`/jobs/${job.job_id}/finish`, result)).status, 204)
  const done = (await call('GET', `/api/v1/runs/${run.run_id}`)).body
  assert.equal(done.run.status, 'COMPLETED')
  assert.equal(done.run.run_id, run.run_id)
  assert.equal(done.run.revision, 'abc1234')
  assert.equal(done.run.violated, sample.Snapshot.run.violated)
  assert.deepEqual(done.findings, sample.Snapshot.findings)
  assert.deepEqual((await call('GET', '/api/v1/runs')).body, [done.run])
})

test('starting twice creates one run', async () => {
  const { body: target } = await choose()
  const [first, again] = [await start(target), await start(target)]
  assert.deepEqual(first.body, again.body)
  assert.equal((await start(target, 'key-2')).body.code, 'RUN_ACTIVE')
  const other = (await choose('other')).body
  assert.equal((await start(other)).body.code, 'KEY_REUSED')
  assert.equal((await start(target, 'key-3')).body.code, 'TARGET_CHANGED')
  assert.deepEqual((await call('GET', '/api/v1/runs')).body, [], 'runs of other targets are hidden')
})

test('every repository is listed with its number of runs', async () => {
  assert.deepEqual((await call('GET', '/api/v1/targets')).body.map(t => t.name), ['ShopAssist'])
  const app = (await choose()).body
  await start(app)
  const job = (await claim()).body
  await worker(`/jobs/${job.job_id}/finish`, { lease_token: job.lease_token, outcome: finished })
  const second = (await start(app, 'key-2')).body
  const other = (await choose('other')).body
  const [newest, used] = (await call('GET', '/api/v1/targets')).body.filter(t => t.environment !== 'SANDBOX')
  assert.deepEqual(Object.keys(used).sort(), Object.keys(sample.Targets[0]).sort())
  assert.deepEqual(Object.keys(used.last_run).sort(), Object.keys(sample.Targets[0].last_run).sort())
  assert.deepEqual(newest, { target_id: other.target_id, name: 'other', environment: 'LOCAL', source: other.source,
    selected: true, runs: 0, last_run: null })
  assert.deepEqual([used.target_id, used.selected, used.runs], [app.target_id, false, 2])
  assert.deepEqual(used.last_run, { run_id: second.run_id, status: 'QUEUED', created_at: second.created_at, confirmed_findings: null })
})

test('a hidden repository leaves the list, keeps its runs and returns when chosen again', async () => {
  const { body: target } = await choose()
  await start(target)
  await choose('other')
  await db.query('UPDATE heimdall.targets SET hidden = true WHERE target_id = $1', [target.target_id])
  const listed = async () => (await call('GET', '/api/v1/targets')).body.find(t => t.target_id === target.target_id)
  assert.equal(await listed(), undefined)
  await choose()
  assert.equal((await listed()).runs, 1)
})

test('folders outside the allowed ones are refused', async () => {
  for (const location of [path.join(root, 'outside'), path.join(root, 'allowed/link'), path.join(root, 'allowed/../outside'),
    path.join(root, 'allowed/missing'), '/', 'relative', '//server/share']) {
    const { status, body } = await call('POST', '/api/v1/target', { type: 'FOLDER', location })
    assert.deepEqual([status, body.code], [400, 'INVALID_INPUT'], location)
  }
})

test('only plain GitHub addresses are accepted', async () => {
  for (const location of ['git@github.com:a/b', 'http://github.com/a/b', 'https://gitlab.com/a/b', 'https://me:token@github.com/a/b',
    'https://github.com/a/b?x=1', 'https://github.com/a/b/tree/main', 'https://github.com/a/..', 'https://github.com.evil.com/a/b'])
    assert.equal((await call('POST', '/api/v1/target', { type: 'GITHUB', location })).status, 400, location)
})

test('a stopped connector loses the job and the next one finishes it', async () => {
  const run = (await start((await choose()).body)).body
  const lost = (await claim()).body
  await expireLease()
  const job = (await claim()).body
  assert.deepEqual([job.run_id, job.attempt], [run.run_id, 2])
  assert.equal((await worker(`/jobs/${job.job_id}/finish`, { lease_token: lost.lease_token, outcome: finished })).body.code, 'LEASE_LOST')
  assert.equal((await worker(`/jobs/${job.job_id}/finish`, { lease_token: job.lease_token, outcome: finished })).status, 204)
})

test('a run fails with a reason after three attempts, and can be started again', async () => {
  const target = (await choose()).body
  const run = (await start(target)).body
  for (let i = 0; i < 3; i++) {
    assert.equal((await claim()).status, 200)
    await expireLease()
  }
  assert.equal((await claim()).status, 204)
  const failed = (await call('GET', `/api/v1/runs/${run.run_id}`)).body
  assert.equal(failed.run.status, 'FAILED')
  assert.match(failed.warnings[0], /stopped 3 times/)
  assert.ok(failed.checks.every(check => check.outcome === 'INCONCLUSIVE'), 'a failed run never looks clean')
  assert.equal((await start(target, 'key-2')).status, 201)
})

test('a reported failure shows its reason', async () => {
  const run = (await start((await choose()).body)).body
  const job = (await claim()).body
  await worker(`/jobs/${job.job_id}/finish`, { lease_token: job.lease_token, outcome: { type: 'JOB_FAILED', error: 'The folder no longer exists.' } })
  assert.deepEqual((await call('GET', `/api/v1/runs/${run.run_id}`)).body.warnings, ['The folder no longer exists.'])
})

test('bad messages are refused in the contract error shape', async () => {
  const { body: target } = await choose()
  const extra = await call('POST', '/api/v1/target', { ...target.source, extra: 1 })
  assert.deepEqual([extra.status, extra.body.code], [400, 'INVALID_INPUT'])
  assert.equal((await call('POST', '/api/v1/runs', { target_id: 'x', revision: 'x', policy_version: 'x' })).status, 400, 'no key')
  assert.equal((await call('GET', '/api/v1/runs/unknown')).body.code, 'NOT_FOUND')
  await start(target)
  const job = (await claim()).body
  const { findings, ...incomplete } = sample.Snapshot
  assert.equal((await worker(`/jobs/${job.job_id}/finish`,
    { lease_token: job.lease_token, outcome: { ...finished, snapshot: incomplete } })).status, 400)
})

test('other websites, other hosts and unknown workers are kept out', async () => {
  const body = { type: 'FOLDER', location: path.join(root, 'allowed/app') }
  assert.equal((await call('POST', '/api/v1/target', body, { origin: 'https://evil.example' })).body.code, 'FORBIDDEN_ORIGIN')
  assert.equal((await call('POST', '/api/v1/target', body, { origin: 'http://localhost:3000' })).status, 200)
  assert.equal((await call('GET', '/api/v1/runs', undefined, { host: 'evil.example' })).status, 403)
  assert.equal((await call('POST', '/internal/v1/jobs/claim', {}, { 'x-worker-token': 'wrong' })).status, 401)
})

test('the dashboard is served in connected mode', async () => {
  assert.match((await call('GET', '/')).body, /<head><script>window\.heimdallRequest/)
  assert.equal((await call('GET', '/assets/app.js')).body, 'ok')
})
