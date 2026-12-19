// npm run target -- /path/to/folder    or    npm run target -- https://github.com/owner/repo
// Same as the dashboard's input box.
import path from 'node:path'

const input = process.argv[2]
if (!input) {
  console.error('Usage: npm run target -- <folder or https://github.com/owner/repo>')
  process.exit(1)
}
const isUrl = input.startsWith('https://')
const response = await fetch(`http://127.0.0.1:${process.env.PORT || 3000}/api/v1/target`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ type: isUrl ? 'GITHUB' : 'FOLDER', location: isUrl ? input : path.resolve(input) })
}).catch(() => null)
const result = await response?.json()
console.log(response?.ok ? `Selected ${result.name} (${result.revision})` : result?.message ?? 'The API is not running. Start it with: npm run dev')
process.exit(response?.ok ? 0 : 1)
