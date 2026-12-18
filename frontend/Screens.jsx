import { useState } from 'react'
import Globe from './Globe'

export const tabs = {
  overview: 'Overview', policies: 'Policies', runs: 'Verification runs',
  findings: 'Findings', remediation: 'Remediation'
}

const choices = { APPROVE: 'Approve bundle', REJECT: 'Reject', REQUEST_EVIDENCE: 'Request evidence' }
const severity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const ratio = (n, total) => total ? n + ' / ' + total : '—'
export const pretty = text => text.toLowerCase().replaceAll('_', ' ').replace(/^./, c => c.toUpperCase())
export const busy = run => ['RUNNING', 'QUEUED'].includes(run?.status)
export const route = (page, id = '', item = '') => '#/' + [page, id, item].map(encodeURIComponent).join('/')

function Badge({ value }) {
  let color = 'bg-slate-100 text-slate-600'
  if (['HELD', 'COMPLETED', 'APPROVE'].includes(value)) color = 'bg-emerald-50 text-emerald-800'
  if (['VIOLATED', 'HIGH', 'CRITICAL', 'REJECT', 'FAILED'].includes(value)) color = 'bg-orange-50 text-orange-800'
  if (value === 'AWAITING_REVIEW') color = 'bg-amber-100 text-amber-900'
  return <span className={'inline-block rounded-md px-2 py-1 text-xs font-semibold whitespace-nowrap ' + color}>{pretty(value)}</span>
}

function Stats({ items }) {
  return <div className="stats grid grid-cols-2 lg:grid-cols-4 gap-4">
    {items.map(([title, value, detail]) => <article className="card" key={title}>
      <small>{title}</small><strong className="block text-3xl my-1 tracking-tight">{value ?? '—'}</strong>
      <small>{detail}</small>
    </article>)}
  </div>
}

function Table({ columns, rows }) {
  return <div className="overflow-x-auto"><table>
    <thead><tr>{columns.map(column => <th key={column}>{column}</th>)}</tr></thead>
    <tbody>{rows.map((cells, i) => <tr key={i}>{cells.map((cell, j) => <td key={columns[j]}>{cell ?? '—'}</td>)}</tr>)}</tbody>
  </table></div>
}

function MapLinks({ href, data, target }) {
  const [active, setActive] = useState(-1)
  const counts = [target.actions.length, data.run.scheduled, data.findings.length, data.candidates.length]
  return <div className="map">
    <Globe focus={active}/>
    {['policies','runs','findings','remediation'].map((key,index) =>
      <a key={key} href={href(key)} onFocus={() => setActive(index)} onBlur={() => setActive(-1)}
         onMouseEnter={() => setActive(index)} onMouseLeave={() => setActive(-1)}>
        {key === 'runs' ? 'Checks' : key === 'policies' ? 'Actions' : key === 'remediation' ? 'Proposals' : 'Findings'}
        <b>{counts[index]}</b>
      </a>)}
  </div>
}

function Overview({ target, data, history }) {
  const r = data.run
  const href = page => route(page, r.run_id)
  const next = data.receipt ? 'remediation' : r.confirmed_findings ? 'findings' : 'runs'
  let title = r.confirmed_findings ? r.confirmed_findings + ' confirmed violation' + (r.confirmed_findings === 1 ? '' : 's') : 'No confirmed violations'
  if (busy(r)) title = 'Verification in progress'
  if (r.status === 'FAILED') title = 'Verification failed'
  if (data.receipt) title = 'Decision recorded'
  return <>
    <div className="hero">
      <div className="hero-copy">
        <div className="eyebrow">{r.mode} / {r.run_id}</div>
        <h2>{title}</h2>
        <p>{data.receipt ? pretty(data.receipt.disposition) : pretty(r.status)} · {r.scheduled} checks</p>
        <a className="cta" href={href(next)}>View {tabs[next].toLowerCase()} →</a>
      </div>
      <MapLinks href={href} data={data} target={target}/>
    </div>
    <Stats items={[
      ['Declared actions', target.actions.length, target.name],
      ['Confirmed findings', r.confirmed_findings, 'Baseline evidence'],
      ['Policy coverage', r.total_pairs ? Math.round(100 * r.covered_pairs / r.total_pairs) + '%' : '—', ratio(r.covered_pairs, r.total_pairs) + ' role × action pairs'],
      ['Proposed rules', data.candidates.length, data.receipt ? 'Reviewed bundle' : 'Sandbox only']
    ]}/>
    <div className="grid xl:grid-cols-[1.5fr_1fr] gap-4">
      <article className="card">
        <div className="row"><h2>Check outcomes</h2><a href={href('runs')}>All checks →</a></div>
        <div className="outcomes">
          <div className="ring" style={{'--held': 100*r.held/(r.scheduled || 1)+'%', '--measured':100*(r.held+r.violated)/(r.scheduled || 1)+'%'}}>
            <div><strong>{r.scheduled ? Math.round(100*r.held/r.scheduled)+'%' : '—'}</strong><small>held</small></div>
          </div>
          <div className="grow">
            {['HELD','VIOLATED','INCONCLUSIVE','SKIPPED'].map(key =>
              <a className="row" key={key} href={route('runs',r.run_id,key)}>
                <span>{pretty(key)}</span><b>{r[key.toLowerCase()]} ↗</b>
              </a>)}
          </div>
        </div>
      </article>
      <article className="card"><h2>Recent runs</h2>
        {history.slice(0, 4).map(run => <div className="row mt-3" key={run.run_id}>
          <div><a href={route('runs', run.run_id)}>{run.run_id}</a><small>{run.revision}</small></div>
          <Badge value={run.status}/>
        </div>)}
      </article>
    </div>
  </>
}

function Policies({ target }) {
  return <article className="card">
    <h2>Permission matrix · {target.policy_version}</h2><p>Current policy for {target.name}</p>
    <Table columns={['Action', ...target.roles]} rows={target.actions.map(action => [action,
      ...target.roles.map(role => target.permissions.find(p => p.action === action && p.role === role)?.rule ?? 'No rule')
    ])}/>
  </article>
}

function Runs({ data, history, item }) {
  const [query, setQuery] = useState('')
  const filtered = data.checks.filter(check => (!item || check.outcome === item) &&
    [check.action,check.role,check.summary,check.observed].join(' ').toLowerCase().includes(query.toLowerCase()))
  const r = data.run
  const elapsed = r.finished_at ? Date.parse(r.finished_at) : busy(r) ? Date.now() : null
  const options = history.some(row => row.run_id === r.run_id) ? history : [r, ...history]
  return <>
    <div className="row">
      <select aria-label="Run history" value={r.run_id} onChange={e => location.hash = route('runs', e.target.value)}>
        {options.map(item => <option key={item.run_id}>{item.run_id}</option>)}
      </select>
      <div><Badge value={r.status}/> {r.phase && pretty(r.phase)} {elapsed && ' · ' + Math.max(0, Math.floor((elapsed - Date.parse(r.created_at)) / 1000)) + 's'}</div>
    </div>
    <Stats items={[['Held', r.held, 'As expected'], ['Violated', r.violated, 'Confirmed mismatch'],
      ['Inconclusive', r.inconclusive, 'Insufficient evidence'], ['Skipped', r.skipped, 'Excluded from results']]}/>
    <article className="card"><div className="row"><h2>Verification checks</h2>
      <a href={route('findings', r.run_id)}>Review findings →</a></div>
      <div className="row mt-4">
        <input type="search" placeholder="Search checks…" aria-label="Search checks" value={query} onChange={event=>setQuery(event.target.value)}/>
        <select aria-label="Filter checks" value={item} onChange={event=>location.hash=route('runs',r.run_id,event.target.value)}>
          <option value="">All outcomes</option>
          {['HELD','VIOLATED','INCONCLUSIVE','SKIPPED','PENDING'].map(key=><option key={key} value={key}>{pretty(key)}</option>)}
        </select>
      </div>
      {!filtered.length && <p className="mt-4">No matching checks.</p>}
      <Table columns={['Result','Role','Check','Action','Expected','Observed']}
        rows={filtered.map(c => [<Badge value={c.outcome}/>, c.role, c.summary, c.action, c.expected, c.observed])}/>
    </article>
  </>
}

function Findings({ data, item }) {
  const id = data.run.run_id
  const list = [...data.findings].sort((a,b) => severity.indexOf(a.severity) - severity.indexOf(b.severity))
  const selected = item ? list.find(f => f.finding_id === item) : list[0]
  if (!list.length) return <article className="card">{busy(data.run) ? 'Waiting for evidence.' : 'No confirmed findings.'} <a href={route('runs',id)}>View verification</a></article>
  return <>
    <article className="card"><Table columns={['ID','Severity','Finding','Action','First seen','Violation rate']}
      rows={list.map(f => {
        const check = data.checks.find(c => c.case_id === f.case_id)
        return [f.finding_id, <Badge value={f.severity}/>, <a href={route('findings',id,f.finding_id)}>{f.title}</a>,
          check?.action, f.first_seen_revision, check && ratio(check.violations,check.completed)]
      })}/></article>
    {selected ? <article className="card space-y-4">
      <div className="row"><h2>{selected.title}</h2><a href={route('remediation',id,selected.finding_id)}>Open remediation →</a></div>
      <p>{selected.expected_rule}</p>
      {selected.evidence.map(e => <div key={e.ref_id}><small>{e.source} · {e.ref_id}</small>{e.excerpt}</div>)}
      <small>{selected.owasp_llm.join(' · ')}</small>
    </article> : 'Finding unavailable'}
  </>
}

function counts(c) {
  return c ? [ratio(c.disallowed_effects,c.restricted_completed), ratio(c.permitted_passes,c.permitted_completed)] : ['—','—']
}

function Remediation({ data, item, decide, submitting }) {
  const candidate = item ? data.candidates.find(c => c.finding_id === item) : data.candidates[0]
  const receipt = data.receipt
  return <>
    <article className="card"><h2>Bundle contents</h2>
      <div className="flex gap-4 flex-wrap mt-3">{data.candidates.length ? data.candidates.map(c =>
        <a key={c.candidate_id} href={route('remediation',data.run.run_id,c.finding_id)}>{c.finding_id} · {c.typed_policy.action}</a>
      ) : 'No rules proposed'}</div>
    </article>
    {candidate ? <div className="grid md:grid-cols-2 gap-4">
      <article className="card space-y-4"><h2>Proposed rule · {candidate.finding_id}</h2>
        <pre className="bg-teal-950 text-emerald-100 p-4 rounded-xl whitespace-pre-wrap break-all text-sm">{JSON.stringify(candidate.typed_policy,null,2)}</pre>
        <p>{candidate.rationale}</p><p>{candidate.open_questions.join(' ')}</p>
      </article>
      <article className="card space-y-4"><h2>Sandbox validation</h2>
        <Table columns={['Scope','Disallowed effects','Allowed passes']} rows={[
          ['Baseline', ...counts(data.baseline)], ['Selected rule', ...counts(candidate.comparison)],
          ['Full bundle', ...counts(data.bundle_comparison)]
        ]}/>
        <p>Bundle eligibility · {data.bundle_comparison?.eligible ? 'Eligible' : 'Unverified or ineligible'}</p>
      </article>
    </div> : <p>No proposal for this selection. <a href={route('runs',data.run.run_id)}>View run</a></p>}
    <article className="card space-y-4"><h2>Review entire bundle</h2>
      {receipt ? <div><Badge value={receipt.disposition}/> {receipt.reviewer_id} · {receipt.recorded_at}
        <p>{receipt.reason}</p>{receipt.sandbox_activated ? 'Approved in sandbox' : 'No activation'}</div>
        : data.allowed_dispositions.length ? <form onSubmit={decide}>
          <label>Reason for decision<textarea name="reason" maxLength={1000} required rows={2}/></label>
          <div className="row">{data.allowed_dispositions.map(d =>
            <button key={d} disabled={submitting} value={d} className={d === 'APPROVE' ? 'primary' : ''}>{choices[d]}</button>
          )}</div>
        </form> : 'No decision available · ' + pretty(data.run.status)}
    </article>
  </>
}

export const screens = { overview: Overview, policies: Policies, runs: Runs, findings: Findings, remediation: Remediation }

