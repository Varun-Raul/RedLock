import { createHash, timingSafeEqual } from 'node:crypto'
import { ApiError } from '../errors.js'

const text = { type: 'string', minLength: 1 }
const strict = (properties, required = Object.keys(properties)) =>
  ({ type: 'object', additionalProperties: false, required, properties })
const lists = ['checks', 'findings', 'candidates', 'allowed_dispositions', 'warnings']
const nulls = ['baseline', 'bundle_comparison', 'bundle_digest', 'receipt']

// The dashboard breaks when a list is missing, so check the outline here and store the rest as received.
const snapshot = strict({
  run: { type: 'object' },
  ...Object.fromEntries(lists.map(key => [key, { type: 'array' }])),
  ...Object.fromEntries(nulls.map(key => [key, {}]))
})
const outcome = {
  oneOf: [
    strict({ type: { const: 'SCAN_FINISHED' }, revision: text, snapshot, report: { type: 'object' } }),
    strict({ type: { const: 'ATTACKS_FINISHED' }, revision: text, snapshot, report: { type: 'object' } }),
    strict({ type: { const: 'REVIEW_RECORDED' }, activated: { type: 'boolean' }, recorded_at: text }),
    strict({ type: { const: 'REVIEW_REFUSED' }, error: { ...text, maxLength: 500 } }),
    strict({ type: { const: 'JOB_FAILED' }, error: { ...text, maxLength: 500 } })
  ]
}
// Code-scan phases plus the workflow's RunPhase names (heimdall/contracts.py), for sandbox attack runs.
const event = strict({ seq: { type: 'integer' }, phase: { enum: ['PREPARE', 'SCAN', 'AI_REVIEW', 'REPORT',
  'RED_BASELINE', 'EVIDENCE_CHECK', 'BLUE_PROPOSAL', 'VALIDATION', 'RECHECK', 'AGGREGATE', 'HUMAN_REVIEW', 'DONE'] },
  message: text, done: { type: 'integer' }, total: { type: 'integer' }, at: text })

const digest = value => createHash('sha256').update(String(value)).digest()

// The calls the Python connector makes: docs/CONTRACT.md section 5.
export default async function workerApi(app, { store, config }) {
  app.addHook('onRequest', async request => {
    if (!timingSafeEqual(digest(request.headers['x-worker-token']), digest(config.workerToken)))
      throw new ApiError(401, 'UNAUTHORIZED', 'The worker token is wrong.')
  })

  app.post('/jobs/claim', {
    schema: { body: strict({ worker_id: text, contract_version: { const: '2.0.0' } }) }
  }, async (request, reply) => await store.claim(config.options, config.sandboxOptions) ?? reply.code(204).send())

  app.post('/jobs/:id/events', {
    schema: { body: strict({ lease_token: text, events: { type: 'array', items: event } }) }
  }, ({ params, body }) => store.progress(params.id, body.lease_token, body.events))

  app.post('/jobs/:id/finish', {
    bodyLimit: 20 * 1024 * 1024,
    schema: { body: strict({ lease_token: text, outcome }) }
  }, async ({ params, body }, reply) => {
    await store.finish(params.id, body.lease_token, body.outcome)
    return reply.code(204).send()
  })
}
