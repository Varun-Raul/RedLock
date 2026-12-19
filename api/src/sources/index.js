// What can be scanned. To add a source, write a file like folder.js and list it here, then teach
// the Python connector to open it (backend/heimdall/connector.py, open_source).
//
// resolve(location, config) checks the input and returns { location, name, revision }.
// It throws invalid('...') with a message for the user. `location` is the normalised form.
import { folder } from './folder.js'
import { github } from './github.js'
import { sandbox } from './sandbox.js'

export const sources = { FOLDER: folder, GITHUB: github, SANDBOX: sandbox }
