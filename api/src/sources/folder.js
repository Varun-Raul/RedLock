import { realpath, stat } from 'node:fs/promises'
import path from 'node:path'
import { invalid } from '../errors.js'
import { git } from './git.js'

const isDrive = folder => path.parse(folder).root === folder

function inside(folder, root) {
  const relative = path.relative(root, folder)
  return relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative)
}

export const folder = {
  environment: 'LOCAL',
  async resolve(input, { scanRoots }) {
    if (/^[\\/]{2}/.test(input)) throw invalid('Network paths cannot be scanned.')
    if (!path.isAbsolute(input)) throw invalid('Enter the full path of the folder.')
    // Links and ".." are resolved before the check, so they cannot lead outside the allowed folders.
    const location = await realpath(input).catch(() => null)
    const roots = (await Promise.all(scanRoots.map(root => realpath(root).catch(() => null)))).filter(Boolean)
    // Same message for "missing" and "not allowed", so it does not reveal what exists elsewhere.
    if (!location || isDrive(location) || !roots.some(root => inside(location, root)) || !(await stat(location)).isDirectory())
      throw invalid('That folder does not exist or is outside the folders allowed in HEIMDALL_SCAN_ROOTS.')
    const revision = await git(['-C', location, 'rev-parse', '--short', 'HEAD']).catch(() => 'local')
    return { location, name: path.basename(location), revision }
  }
}
