import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

const run = promisify(execFile)

// Runs git without the user's settings, saved sign-in or prompts.
export async function git(args, timeout = 20_000) {
  const env = { ...process.env, HOME: '/nonexistent', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1',
    GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '', SSH_ASKPASS: '' }
  for (const name of ['XDG_CONFIG_HOME', 'GIT_DIR', 'GIT_WORK_TREE']) delete env[name]
  const { stdout } = await run('git', args, { env, timeout })
  return stdout.trim()
}
