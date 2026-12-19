const text = maxLength => ({ type: 'string', minLength: 1, maxLength })
const body = properties => ({ type: 'object', additionalProperties: false, required: Object.keys(properties), properties })
const headers = { type: 'object', required: ['idempotency-key'], properties: { 'idempotency-key': text(200) } }

// The calls the dashboard makes: docs/CONTRACT.md section 2.
export default async function dashboardApi(app, { store, sources, config }) {
  app.get('/target', () => store.target())
  app.get('/targets', () => store.targets())

  app.post('/target', {
    schema: { body: body({ type: { type: 'string', enum: Object.keys(sources) }, location: text(1000) }) }
  }, async ({ body: { type, location } }) => {
    const source = sources[type]
    return store.selectTarget(type, source.environment, await source.resolve(location.trim(), config))
  })

  app.get('/runs', () => store.runs())
  app.get('/runs/:id', ({ params }) => store.snapshot(params.id))

  app.post('/runs', {
    schema: { headers, body: body({ target_id: text(200), revision: text(200), policy_version: text(200) }) }
  }, async (request, reply) => reply.code(201).send(await store.startRun(request.body, request.headers['idempotency-key'])))

  // Only sandbox runs have something to approve, and they come after scans (contract section 7).
  // The reviewer is a fixed identity Node owns; it never comes from the request body.
  app.post('/runs/:id/decision', {
    schema: { headers, body: body({ disposition: { type: 'string', enum: ['APPROVE', 'REJECT', 'REQUEST_EVIDENCE'] },
      reason: text(1000), bundle_digest: text(200) }) }
  }, async ({ params, body }) => store.decision(params.id, body, config.reviewer))
}
