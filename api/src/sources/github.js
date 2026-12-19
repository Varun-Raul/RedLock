import { invalid } from '../errors.js'
import { git } from './git.js'

const REPO = /^https:\/\/github\.com\/([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?$/

export const github = {
  environment: 'GITHUB',
  async resolve(input) {
    const [, owner, name] = REPO.exec(input) || []
    if (!name || ['.', '..'].includes(name)) throw invalid('Enter a public repository as https://github.com/owner/repo.')
    const location = `https://github.com/${owner}/${name}`
    const head = await git(['ls-remote', location, 'HEAD']).catch(() => null)
    if (head === null) throw invalid('The repository could not be opened. Check the address and that it is public.')
    if (!head) throw invalid('The repository is empty.')
    return { location, name, revision: head.slice(0, 7) }
  }
}
