import Fastify from 'fastify'
import { ApiError } from './errors.js'
import { sources as defaultSources } from './sources/index.js'
import { createStore } from './store.js'
import dashboardApi from './routes/dashboard.js'
import workerApi from './routes/worker.js'
import pages from './routes/pages.js'

const LOCAL = ['localhost', '127.0.0.1']

export async function buildApp({ config, db, sources = defaultSources, logger = false }) {
  const app = Fastify({
    logger,
    // Reject unknown fields and wrong types instead of quietly fixing them.
    ajv: { customOptions: { removeAdditional: false, coerceTypes: false } }
  })

  // No login in the POC, so other websites must not be able to use the API through the user's browser.
  app.addHook('onRequest', async request => {
    if (!LOCAL.includes(request.hostname)) throw new ApiError(403, 'FORBIDDEN_ORIGIN', 'Open Heimdall on this computer.')
    const { origin } = request.headers
    if (request.method !== 'GET' && origin !== undefined && origin !== `http://${request.host}`)
      throw new ApiError(403, 'FORBIDDEN_ORIGIN', 'This request came from another website.')
  })

  app.setErrorHandler((error, request, reply) => {
    if (error instanceof ApiError) return reply.code(error.status).send({ code: error.code, message: error.message })
    if (error.statusCode >= 400 && error.statusCode < 500)
      return reply.code(error.statusCode).send({ code: 'INVALID_INPUT', message: error.message })
    request.log.error({ name: error.name, code: error.code, stack: error.stack }, 'request failed')
    return reply.code(500).send({ code: 'INTERNAL', message: 'Something went wrong. Check the API log.' })
  })
  app.setNotFoundHandler((request, reply) => reply.code(404).send({ code: 'NOT_FOUND', message: 'Not found.' }))

  const store = createStore(db)
  await store.ensureSandboxTarget() // so ShopAssist is in the Repositories table from the start
  await app.register(dashboardApi, { prefix: '/api/v1', store, sources, config })
  await app.register(workerApi, { prefix: '/internal/v1', store, config })
  await app.register(pages, { dir: config.dashboardDir })
  return app
}
