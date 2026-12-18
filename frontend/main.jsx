import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { tabs, screens, busy, route } from './Screens'
import { api } from './api'
import Login from './Login'
import './style.css'

const icons = { overview: '◫', policies: '▤', runs: '▷', findings: '◎', remediation: '✧' }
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
        const [target, history] = await Promise.all([api.target(), api.history()])
        const runId = id || history[0]?.run_id
        const data = runId ? await api.snapshot(runId) : null
        if (disposed) return
        setState({ target, history, data, hash })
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

  const { target, data, history } = state || {}
  const run = data?.run
  function start() {
    const { target_id, revision, policy_version } = target
    const input = { target_id, revision, policy_version }
    submit(JSON.stringify(input), async key => {
      const next = await api.start(input, key)
      location.hash = route('runs', next.run_id)
    })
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

  return <div className="min-h-screen lg:grid lg:grid-cols-[224px_minmax(0,1fr)]">
    <aside className="sidebar p-4 border-r border-slate-200 lg:sticky lg:top-0 lg:h-screen flex flex-col">
      <a href="#/overview" className="flex items-center gap-2 text-2xl tracking-tight font-bold text-slate-900 px-2 lg:mt-3">
        <i className="brand"/>Heimdall
      </a>
      <div className="hidden lg:block px-3 py-5 my-6 border-y border-slate-200 font-semibold">
        {target?.name}<small>Sandbox · {target?.revision}</small>
      </div>
      <nav className="flex lg:flex-col gap-1 overflow-x-auto pt-3 lg:pt-0" aria-label="Workspace">
        {Object.entries(tabs).map(([name, title]) => {
          
          return <a key={name} aria-current={name === page ? 'page' : undefined}
            className="relative flex shrink-0 items-center gap-3 px-3 py-3 text-slate-600 rounded-lg hover:bg-teal-50 aria-[current]:text-white"
            href={route(name, ['overview','policies'].includes(name) ? '' : run?.run_id)}>
            {name === page && <span className="absolute inset-0 nav-active rounded-lg"/>}
            <span aria-hidden="true" className="relative text-lg">{icons[name]}</span><span className="relative">{title}</span>
          </a>
        })}
      </nav>
      <footer className="account"> <strong>{logout ? "Admin" : "Sandbox workspace"}</strong>
        <small>{window.heimdallRequest ? 'Connected' : 'Mock data · Browser only'}</small>
        {logout && <button onClick={logout}>Sign out</button>}
      </footer>
    </aside>
    <main className="min-w-0 px-[5%] pb-12">
      <header className="row py-5 border-b border-slate-200 text-sm text-slate-600">
        <span>{target?.name} / {tabs[page]} · {page === 'policies' ? target?.revision : run?.revision || target?.revision} · {window.heimdallRequest ? 'Sandbox' : 'Demo data'}</span>
        <button className="primary flex items-center gap-2" id="start" disabled={!target || submitting || busy(run)} onClick={start}>
          ▷ {busy(run) ? "Running…" : "Run verification"}
        </button>
      </header>
      {error && <div role="alert" className="row mt-4 p-3 rounded-lg bg-orange-50 text-orange-900">{error}<button onClick={reload}>Retry</button></div>}
      <section key={hash} className="space-y-5 mt-6">
        <h1 className="text-3xl md:text-4xl font-bold tracking-tight">{page === 'overview' ? 'Security overview' : tabs[page]}</h1>
        {state?.hash !== hash ? <p>Loading workspace…</p> : data || page === 'policies' ?
          <Screen key={data?.bundle_digest} {...{target,data,history,item,decide,submitting}}/> :
          <p>No runs yet. Start verification to collect evidence.</p>}
        {page !== 'policies' && data?.warnings.map(w => <small key={w}>{w}</small>)}
      </section>
    </main>
  </div>
}

createRoot(document.getElementById('root')).render(<Login>{logout => <App logout={logout}/>}</Login>)

