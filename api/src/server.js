import { buildApp } from './app.js'
import { loadConfig } from './config.js'
import { openDatabase } from './db/index.js'

const config = loadConfig()
const db = await openDatabase(config)
const app = await buildApp({ config, db, logger: true })

for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, async () => {
  await app.close()
  await db.close()
  process.exit(0)
})
await app.listen({ host: '127.0.0.1', port: config.port })
