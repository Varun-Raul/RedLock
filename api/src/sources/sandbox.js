import { invalid } from '../errors.js'

// The only sandbox target in the POC: the built-in ShopAssist fixture (backend/heimdall/fixture/).
// docs/CONTRACT.md section 7.
const LOCATION = 'shopassist'

export const sandbox = {
  environment: 'SANDBOX',
  async resolve(input) {
    if (input.trim() !== LOCATION) throw invalid(`The only sandbox target is "${LOCATION}".`)
    return { location: LOCATION, name: 'ShopAssist', revision: 'shopassist-demo' }
  }
}
