import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { existsSync } from 'node:fs'
import serveStatic from '@fastify/static'

// Switches the unmodified dashboard from sample data to this API (contract section 2).
const CONNECT = '<script>window.heimdallRequest = (path, options) => fetch(path, options)</script>'

export default async function pages(app, { dir }) {
  const page = async (request, reply) => {
    const html = await readFile(path.join(dir, 'index.html'), 'utf8').catch(() => null)
    reply.type('text/html').header('Cache-Control', 'no-cache')
    return html ? html.replace('<head>', '<head>' + CONNECT)
      : 'The dashboard is not built yet. Run "npm install && npm run build" in frontend/, then restart the API.'
  }
  app.get('/', page)
  app.get('/index.html', page)
  if (existsSync(path.join(dir, 'assets')))
    await app.register(serveStatic, { root: path.join(dir, 'assets'), prefix: '/assets/' })
}
