import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { tabs, screens, introFor, busy, route, Repositories, Running } from './Screens'
import { api } from './api'
import Login from './Login'
import './style.css'

const kinds = { LOCAL: 'Local folder', GITHUB: 'GitHub repository', SANDBOX: 'Practice shop' }
function App({ logout }) {
  const [hash, setHash] = useState(location.hash)
  const [state, setState] = useState(null)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [refresh, setRefresh] = useState(0)
  const keys = useRef(new Map())
  const [requested, id, item] = hash.slice(2).split('/').map(decodeURIComponent)
  const page = Object.hasOwn(tabs, requested) ? requested : 'overview'
  const Screen = screens[page]
  const reload = () => setRefresh(value => value + 1)

  useEffect(() => {
    const navigate = () => {
      setHash(location.hash)
      window.scrollTo(0, 0)
    }
    window.addEventListener('hashchange', navigate)
    window.addEventListener('focus', reload)
    return () => {
      window.removeEventListener('hashchange', navigate)
      window.removeEventListener('focus', reload)
    }
  }, [])

  useEffect(() => {
    let disposed = false
    let timer
    async function load(attempt = 0) {
      try {
        const targets = await api.targets()
        // Nothing chosen yet: show the input box instead of an error.
        const [target, history] = targets.some(t => t.selected) ? await Promise.all([api.target(), api.history()]) : [null, []]
        const runId = id || history[0]?.run_id
        const data = runId ? await api.snapshot(runId) : null
        if (disposed) return
        setState({ target, targets, history, data, hash })
        setError('')
        if (busy(data?.run)) timer = setTimeout(load, 2000)
      } catch (err) {
        if (disposed) return
        setError(err.message)
        if (attempt < 3) timer = setTimeout(() => load(attempt + 1), 4000 * 2 ** attempt)
      }
    }
    load()
    return () => {
      disposed = true
      clearTimeout(timer)
    }
  }, [hash, refresh])

  async function submit(intent, operation) {
    if (submitting) return
    setSubmitting(true)
    if (!keys.current.has(intent)) keys.current.set(intent, crypto.randomUUID())
    try {
      await operation(keys.current.get(intent))
      keys.current.delete(intent)
      reload()
    } catch (err) {
      setError(err.message)
    } finally {
      setSubmitting(false)
    }
  }

  const { target, targets, data, history } = state || {}
  const run = data?.run
  function start() {
    const { target_id, revision, policy_version } = target
    const input = { target_id, revision, policy_version }
    submit(JSON.stringify(input), async key => {
      const next = await api.start(input, key)
      location.hash = route('runs', next.run_id)
    })
  }
  function choose(source) {
    submit('choose' + JSON.stringify(source), async () => {
      await api.choose(source)
      location.hash = '#/overview'
    })
  }
  function chooseTyped(event) {
    event.preventDefault()
    const location = event.currentTarget.elements.location.value.trim().replace(/(?<=.)[\\/]+$/, '')
    if (location) choose({ type: /^https?:/i.test(location) ? 'GITHUB' : 'FOLDER', location })
  }
  function decide(event) {
    event.preventDefault()
    const reason = event.currentTarget.elements.reason.value.trim()
    if (!reason) return setError('Enter a reason before deciding.')
    const disposition = event.nativeEvent.submitter?.value
    if (!disposition) return
    const input = { disposition, reason, bundle_digest: data.bundle_digest }
    submit(run.run_id + JSON.stringify(input), key => api.decide(run.run_id, input, key))
  }

  const connected = Boolean(window.heimdallRequest)
  const stale = !state || (id && page !== 'policies' && run?.run_id !== id)
  const incomplete = data?.warnings.filter(w => /incomplete|^Showing the/.test(w)) ?? []
  const notes = data?.warnings.filter(w => !incomplete.includes(w) && !w.startsWith('Waiting for the scanner')) ?? []

  return <div className="shell">
    <aside className="sidebar">
      <a href="#/overview" className="wordmark"><i className="brand"/>Heimdall</a>
      <nav aria-label="Main">
        {Object.entries(tabs).map(([name, title]) =>
          <a key={name} aria-current={name === page ? 'page' : undefined}
            href={route(name, name === 'policies' ? '' : run?.run_id)}>{title}</a>)}
      </nav>
      <footer>{connected ? 'Live results' : 'Sample data'}
        {logout && <button onClick={logout}>Sign out</button>}
      </footer>
    </aside>
    <main>
      <header className="row">
        <div><strong>{target?.name ?? 'No repository'}</strong>
          <small>{target ? `${kinds[target.environment] ?? target.environment} · version ${run?.revision ?? target.revision}` : 'Choose what to check'}</small></div>
        {connected && <form key={target?.target_id} className="chooser" onSubmit={chooseTyped}>
          <input name="location" autoComplete="off" required maxLength={1000} aria-label="Folder or GitHub repository"
            placeholder="Folder path or GitHub link"/>
          <button disabled={submitting}>Use this</button>
        </form>}
        <button className="primary" id="start" disabled={!target || submitting || busy(run)} onClick={start}>
          {submitting || busy(run) ? <><i className="spinner" aria-hidden="true"/>{busy(run) ? 'Running…' : 'Please wait…'}</> : 'Run verification'}
        </button>
      </header>
      {!connected && <p className="notice">Sample data. The numbers are illustrative.</p>}
      {error && <div role="alert" className="notice row" data-tone="bad">{error}<button onClick={reload}>Try again</button></div>}
      {busy(run) && <Running key={run.run_id} run={run} name={target.name}/>}
      <section className="screen">
        <div><h1>{tabs[page]}</h1>{introFor(page) && <p>{introFor(page)}</p>}</div>
        {page !== 'policies' && !stale && incomplete.map(w => <p className="notice" data-tone="warn" key={w}>{w}</p>)}
        {stale ? <p>Loading…</p> : !target ?
          <p className="card">Enter a folder or a public GitHub repository above to begin.</p> : data || page === 'policies' ?
          <Screen key={run?.run_id + page} {...{target,data,history,item,decide,submitting}}/> :
          <p className="card">No checks yet. Press Run verification to start.</p>}
        {!stale && page === 'overview' && targets.length > 0 && <Repositories {...{targets,choose,submitting}}/>}
        {!stale && page !== 'policies' && notes.length > 0 &&
          <div className="notes">{notes.map(w => <small key={w}>{w}</small>)}</div>}
      </section>
    </main>
  </div>
}

createRoot(document.getElementById('root')).render(<Login>{logout => <App logout={logout}/>}</Login>)

