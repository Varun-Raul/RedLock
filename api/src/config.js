import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const repo = fileURLToPath(new URL('../..', import.meta.url))

function workerToken(dataDir) {
  const file = path.join(dataDir, 'worker-token')
  if (!existsSync(file)) writeFileSync(file, randomBytes(32).toString('hex'), { mode: 0o600 })
  return readFileSync(file, 'utf8').trim()
}

export function loadConfig(env = process.env) {
  const dataDir = path.join(repo, 'api', '.data')
  mkdirSync(dataDir, { recursive: true })
  const triage = env.HEIMDALL_TRIAGE || 'none'
  if (!['none', 'ollama'].includes(triage)) throw new Error('HEIMDALL_TRIAGE must be none or ollama')
  return {
    port: Number(env.PORT || 3000),
    scanRoots: (env.HEIMDALL_SCAN_ROOTS || repo).split(path.delimiter).filter(Boolean),
    databaseUrl: env.DATABASE_URL || null,
    databaseDir: path.join(dataDir, 'pg'),
    workerToken: env.HEIMDALL_WORKER_TOKEN || workerToken(dataDir),
    options: { triage, model: env.HEIMDALL_MODEL || null },
    // Scripted assistant + stub Blue only in connected mode (docs/BACKEND_HANDOFF.md "to decide together" #1).
    sandboxOptions: { mode: 'SCRIPTED', repetitions: Number(env.HEIMDALL_SANDBOX_REPS || 3) },
    // Must be one of the names in HEIMDALL_REVIEWERS on the connector (default on both sides: "reviewer").
    reviewer: env.HEIMDALL_REVIEWER || 'reviewer',
    dashboardDir: path.join(repo, 'frontend', 'dist')
  }
}
