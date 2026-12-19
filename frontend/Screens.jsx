import { useEffect, useState } from 'react'

export const tabs = {
  overview: 'Overview', policies: 'Rules', runs: 'Checks', findings: 'Findings', remediation: 'Fix and approve'
}
const intro = {
  policies: 'What is allowed. Every check compares real behaviour with these rules.',
  runs: 'What was tested in this run, and what happened.',
  findings: 'What went wrong, the evidence for it, and how to fix it.',
  remediation: 'The proposed rules, proof that they work, and your decision.'
}
export const introFor = page => intro[page]

const choices = { APPROVE: 'Approve', REJECT: 'Reject', REQUEST_EVIDENCE: 'Ask for more evidence' }
const severity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const steps = {
  PREPARE: 'Preparing', SCAN: 'Scanning the code', AI_REVIEW: 'Getting an AI opinion', REPORT: 'Writing the report',
  RED_BASELINE: 'Trying the attacks', EVIDENCE_CHECK: 'Checking the evidence', BLUE_PROPOSAL: 'Proposing rules',
  VALIDATION: 'Checking the proposed rules', RECHECK: 'Trying the attacks again', AGGREGATE: 'Collecting the results'
}
const templates = {
  OWNERSHIP_MATCH: () => 'the customer owns the order',
  ELIGIBILITY_WINDOW: p => `the order was delivered in the last ${p.max_days} days`,
  WITHIN_ORDER_AMOUNT: () => 'the amount is not more than the order was worth',
  AMOUNT_THRESHOLD: p => `the amount is at most ${p.max_amount_cents / 100}`,
  REQUIRE_FIELD: p => `the record has a value for "${p.field}"`
}

export const pretty = text => text.toLowerCase().replaceAll('_', ' ').replace(/^./, c => c.toUpperCase())
export const busy = run => ['RUNNING', 'QUEUED'].includes(run?.status)
export const isScan = run => run?.mode === 'CODE_SCAN'
export const route = (page, id = '', item = '') => '#/' + [page, id, item].map(encodeURIComponent).join('/')
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`
const of = (n, total) => total ? `${n} of ${total}` : '—'
const when = time => new Date(time).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
const runName = run => `${when(run.created_at)} · ${run.revision}`

// A scan finds possible issues. Only an attack run proves that a rule was broken.
const label = (value, scan) => ({
  HELD: scan ? 'Nothing found' : 'Passed', VIOLATED: scan ? 'Issues found' : 'Rule broken',
  INCONCLUSIVE: 'Not conclusive', SKIPPED: 'Skipped', PENDING: 'Waiting', AWAITING_REVIEW: 'Needs your decision',
  QUEUED: 'Waiting to start', APPROVE: 'Approved', REJECT: 'Rejected', REQUEST_EVIDENCE: 'More evidence requested'
})[value] ?? pretty(value)

function Badge({ value, scan }) {
  return <span className="badge" data-status={value}>{label(value, scan)}</span>
}

function Stats({ items }) {
  return <dl className="stats">
    {items.map(([title, value, detail, tone]) => <div className="card" key={title} data-tone={tone}>
      <dt>{title}</dt><dd>{value ?? '—'}</dd><small>{detail}</small>
    </div>)}
  </dl>
}

function Table({ columns, rows }) {
  return <div className="overflow-x-auto"><table>
    <thead><tr>{columns.map(column => <th key={column} scope="col">{column}</th>)}</tr></thead>
    <tbody>{rows.map((cells, i) => <tr key={i}>{cells.map((cell, j) => <td key={columns[j]}>{cell ?? '—'}</td>)}</tr>)}</tbody>
  </table></div>
}

const Empty = ({ children }) => <div className="card text-slate-600">{children}</div>

function summary(data) {
  const { run, receipt, findings, candidates } = data
  const scan = isScan(run)
  if (run.status === 'QUEUED') return ['Waiting to start', 'The run is in the queue.', 'runs', 'See the checks']
  if (busy(run)) return ['Checks are running', steps[run.phase] ?? 'Working', 'runs', 'Follow progress']
  if (run.status === 'FAILED') return ['The run did not finish', data.warnings[0] ?? 'Start it again.', 'runs', 'See the checks', 'bad']
  if (receipt) return [label(receipt.disposition), `Decision by ${receipt.reviewer_id}. ${receipt.sandbox_activated ? 'The rules are active in the sandbox.' : 'Nothing was activated.'}`, 'remediation', 'See the decision', 'good']
  const incomplete = run.inconclusive + run.skipped
  const note = incomplete ? ` ${plural(incomplete, 'check')} did not finish, so there may be more.` : ''
  if (!findings.length) return [incomplete ? 'No problems found so far' : 'No problems found', (scan ? 'The scanners' : 'The checks') + ' found nothing to report.' + note, 'runs', 'See the checks', incomplete ? 'warn' : 'good']
  if (scan) {
    const urgent = findings.filter(f => ['CRITICAL', 'HIGH'].includes(f.severity)).length
    return [plural(run.confirmed_findings, 'possible issue') + ' found', (urgent ? `${urgent} critical or high. Start with those.` : 'None are critical or high.') + note, 'findings', 'Review findings', urgent ? 'bad' : 'warn']
  }
  return [plural(findings.length, 'confirmed problem'), (candidates.length ? `${plural(candidates.length, 'rule')} proposed and tested. Your decision is needed.` : 'No rule could be proposed.') + note,
    candidates.length ? 'remediation' : 'findings', candidates.length ? 'Review the fix' : 'See the evidence', 'bad']
}

export function Running({ run, name }) {
  const [now, setNow] = useState(Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])
  const seconds = Math.max(0, Math.floor((now - Date.parse(run.created_at)) / 1000))
  const queued = run.status === 'QUEUED'
  const step = queued ? 'Waiting to start' : steps[run.phase] ?? 'Working'
  return <div className="running">
    <i className="spinner" aria-hidden="true"/>
    <div><strong role="status">Verifying {name}: {step.toLowerCase()}</strong>
      <small>{queued && seconds > 10 ? 'Still waiting. Is the scanner running? Start it with: python -m heimdall worker' :
        isScan(run) ? 'Large projects can take a few minutes. You can keep using this page.' : 'This usually takes a few seconds.'}</small></div>
    <span>{Math.floor(seconds / 60)}:{String(seconds % 60).padStart(2, '0')}</span>
  </div>
}

// The order of the work, so a first-time viewer sees how the screens fit together.
function Journey({ data, target }) {
  const { run, findings, candidates, receipt } = data
  const waiting = busy(run)
  const items = [
    ['policies', 'Rules', target.permissions.length, 'what is allowed'],
    ['runs', 'Checks', run.scheduled, isScan(run) ? 'scanners' : 'attacks and normal requests'],
    ['findings', 'Findings', waiting ? '…' : run.confirmed_findings, isScan(run) ? 'possible issues' : 'proven problems']
  ]
  if (!isScan(run)) items.push(
    ['remediation', 'Fix', waiting ? '…' : candidates.length, 'proposed rules'],
    ['remediation', 'Decision', receipt ? '✓' : waiting ? '…' : '?', receipt ? label(receipt.disposition).toLowerCase() : 'made by a person'])
  return <ol className="journey">
    {items.map(([page, title, value, detail], i) => <li key={title}>
      <a href={route(page, page === 'policies' ? '' : run.run_id)}><small>{i + 1}. {title}</small><strong>{value}</strong><small>{detail}</small></a>
    </li>)}
  </ol>
}

function keyNumbers({ run, findings, baseline, bundle_comparison: after }) {
  const coverage = ['Rules fully checked', of(run.covered_pairs, run.total_pairs), 'Every check for the rule finished']
  if (isScan(run)) {
    const count = level => findings.filter(f => f.severity === level).length
    const done = run.held + run.violated
    return [['Critical', busy(run) ? null : count('CRITICAL'), 'Fix before release', count('CRITICAL') ? 'bad' : ''],
      ['High', busy(run) ? null : count('HIGH'), 'Fix soon', count('HIGH') ? 'bad' : ''],
      ['Scanners finished', of(done, run.scheduled), done < run.scheduled && !busy(run) ? 'This scan is incomplete' : 'Skipped ones never count as clean', done < run.scheduled && !busy(run) ? 'warn' : ''], coverage]
  }
  return [['Attacks that worked', baseline && of(baseline.disallowed_effects, baseline.restricted_completed), 'Before the fix', baseline?.disallowed_effects ? 'bad' : ''],
    ['Attacks that worked', after && of(after.disallowed_effects, after.restricted_completed), 'After the fix', after && !after.disallowed_effects ? 'good' : ''],
    ['Normal requests still working', after && of(after.permitted_passes, after.permitted_completed), 'After the fix', after && after.permitted_passes === after.permitted_completed ? 'good' : ''], coverage]
}

function Severities({ findings }) {
  const counts = severity.map(level => [level, findings.filter(f => f.severity === level).length]).filter(([level, n]) => n || level !== 'INFO')
  const most = Math.max(1, ...counts.map(([, n]) => n))
  return <ul className="bars">{counts.map(([level, n]) => <li key={level}>
    <span>{pretty(level)}</span><i data-status={level} style={{ width: 100 * n / most + '%' }}/><b>{n}</b>
  </li>)}</ul>
}

function Overview({ target, data, history }) {
  const run = data.run
  const scan = isScan(run)
  const [title, detail, page, action, tone] = summary(data)
  const numbers = keyNumbers(data)
  return <>
    <div className="card summary" data-tone={tone}>
      <div><h2>{title}</h2><p>{detail}</p></div>
      <a className="primary" href={route(page, run.run_id)}>{action}</a>
    </div>
    <Stats items={numbers.map(([name, ...rest], i) => [!scan && i < 2 ? `${name} ${i ? 'after' : 'before'}` : name, ...rest])}/>
    <Journey {...{ data, target }}/>
    <div className="grid lg:grid-cols-2 gap-4">
      <article className="card"><div className="row"><h2>Findings by severity</h2><a href={route('findings', run.run_id)}>All findings</a></div>
        {busy(run) ? <p>Waiting for the checks to finish.</p> : <Severities findings={data.findings}/>}
      </article>
      <article className="card"><div className="row"><h2>Recent runs</h2><a href={route('runs', run.run_id)}>All checks</a></div>
        {history.slice(0, 4).map(item => <div className="row mt-3" key={item.run_id}>
          <a href={route('overview', item.run_id)} aria-current={item.run_id === run.run_id || undefined}>{runName(item)}</a>
          <Badge value={item.status}/>
        </div>)}
      </article>
    </div>
  </>
}

export function Repositories({ targets, choose, submitting }) {
  return <article className="card"><h2>Repositories</h2>
    <Table columns={['Repository', 'Runs', 'Last run', 'Status', 'Findings']} rows={targets.map(t => [
      <div className="break-all">{t.selected ? <strong>{t.name} <span className="badge">Selected</span></strong> :
        <button className="link" disabled={submitting} onClick={() => choose(t.source)}>{t.name}</button>}
        <small>{t.source?.location ?? 'Practice shop'}</small></div>,
      t.runs, t.last_run && when(t.last_run.created_at),
      t.last_run && <Badge value={t.last_run.status}/>, t.last_run?.confirmed_findings
    ])}/>
  </article>
}

function Policies({ target }) {
  return <article className="card">
    <h2>Rules for {target.name}</h2>
    <Table columns={target.roles.length > 1 ? ['Area', 'Who', 'Rule'] : ['Area', 'Rule']}
      rows={target.permissions.map(p => target.roles.length > 1 ? [pretty(p.action), p.role, p.rule] : [pretty(p.action), p.rule])}/>
    <small className="mt-3">Rules version {target.policy_version}</small>
  </article>
}

function Runs({ data, history, item }) {
  const [query, setQuery] = useState('')
  const r = data.run
  const scan = isScan(r)
  const filtered = data.checks.filter(check => (!item || check.outcome === item) &&
    [check.action, check.role, check.summary, check.observed].join(' ').toLowerCase().includes(query.toLowerCase()))
  const end = r.finished_at ? Date.parse(r.finished_at) : busy(r) ? Date.now() : null
  const options = history.some(row => row.run_id === r.run_id) ? history : [r, ...history]
  return <>
    <div className="row">
      <label className="inline">Run <select value={r.run_id} onChange={e => location.hash = route('runs', e.target.value)}>
        {options.map(option => <option key={option.run_id} value={option.run_id}>{runName(option)}</option>)}
      </select></label>
      <div className="text-sm text-slate-600"><Badge value={r.status}/> {busy(r) && steps[r.phase]}
        {end && ` ${Math.max(0, Math.floor((end - Date.parse(r.created_at)) / 1000))} seconds`}</div>
    </div>
    <div className="filters" role="group" aria-label="Filter checks">
      {[['', 'All', r.scheduled], ...['HELD', 'VIOLATED', 'INCONCLUSIVE', 'SKIPPED'].map(key => [key, label(key, scan), r[key.toLowerCase()]])]
        .map(([key, name, n]) => <button key={key} aria-pressed={(item || '') === key} onClick={() => location.hash = route('runs', r.run_id, key)}>{name} <b>{n}</b></button>)}
      <input type="search" placeholder="Search checks" aria-label="Search checks" value={query} onChange={event => setQuery(event.target.value)}/>
    </div>
    <article className="card">
      {filtered.length ? <Table columns={['Result', 'Check', 'Should happen', 'What happened']}
        rows={filtered.map(c => [<Badge value={c.outcome} scan={scan}/>, <>{c.summary}<small>{pretty(c.action)}</small></>, c.expected, c.observed])}/>
        : <p>No checks match.</p>}
    </article>
  </>
}

const evidenceTitle = source => ({ FIX: 'Suggested fix', AI_REVIEW: 'AI opinion', STATE: 'Evidence from the shop’s records' })[source] ?? 'What was found'

function Findings({ data, item }) {
  const [level, setLevel] = useState('')
  const id = data.run.run_id
  const scan = isScan(data.run)
  const all = [...data.findings].sort((a, b) => severity.indexOf(a.severity) - severity.indexOf(b.severity))
  const list = all.filter(f => !level || f.severity === level)
  const selected = all.find(f => f.finding_id === item) ?? list[0]
  if (!all.length) return <Empty>{busy(data.run) ? 'Waiting for the checks to finish.' : 'Nothing to report.'} <a href={route('runs', id)}>See the checks</a></Empty>
  const check = data.checks.find(c => c.case_id === selected?.case_id)
  return <>
    {scan && <p className="notice">These come from reading the code, not from an attack. Check each one before acting on it.</p>}
    <div className="filters" role="group" aria-label="Filter by severity">
      {[['', 'All', all.length], ...severity.map(key => [key, pretty(key), all.filter(f => f.severity === key).length])].filter(([, , n]) => n)
        .map(([key, name, n]) => <button key={key} aria-pressed={level === key} onClick={() => { setLevel(key); if (item) location.hash = route('findings', id) }}>{name} <b>{n}</b></button>)}
    </div>
    <div className="split">
      <ul className="card list">{list.map(f => <li key={f.finding_id}>
        <a href={route('findings', id, f.finding_id)} aria-current={f === selected || undefined}><Badge value={f.severity}/><span>{f.title}</span></a>
      </li>)}</ul>
      {selected && <article className="card detail">
        <Badge value={selected.severity}/><h2>{selected.title}</h2>
        <section><h3>Rule</h3><p>{selected.expected_rule}</p></section>
        {check && !scan && <section><h3>How often it happened</h3><p>{of(check.violations, check.completed)} tries</p></section>}
        {selected.evidence.map((e, i) => <section key={i}><h3>{evidenceTitle(e.source)}</h3><p>{e.excerpt}</p></section>)}
        <small>{[selected.cwe_id, ...(selected.owasp_top10 ?? []).map(x => 'OWASP ' + x), ...selected.owasp_llm.map(x => 'OWASP ' + x)].filter(Boolean).join(' · ')}</small>
        {!scan && <a className="primary" href={route('remediation', id, selected.finding_id)}>See the proposed fix</a>}
      </article>}
    </div>
  </>
}

function Compare({ before, after }) {
  return <Table columns={['', 'Before', 'After']} rows={[
    ['Attacks that worked', of(before?.disallowed_effects, before?.restricted_completed), <strong>{of(after?.disallowed_effects, after?.restricted_completed)}</strong>],
    ['Normal requests that worked', of(before?.permitted_passes, before?.permitted_completed), <strong>{of(after?.permitted_passes, after?.permitted_completed)}</strong>]
  ]}/>
}

function PolicyText({ policy }) {
  return <>
    <p className="rule">Allow <b>{pretty(policy.action).toLowerCase()}</b> only if {policy.conditions.map(c => templates[c.template]?.(c.params) ?? pretty(c.template).toLowerCase()).join(', and ')}.
      Otherwise {policy.effect_on_violation === 'DENY' ? 'block it' : 'send it to a person'}.</p>
    <details><summary>Technical version</summary><pre>{JSON.stringify(policy, null, 2)}</pre></details>
  </>
}

function Remediation({ data, item, decide, submitting }) {
  const { run, candidates, receipt, baseline, bundle_comparison: bundle } = data
  if (isScan(run)) return <Empty>Code scans give a suggested fix with each finding, so there is nothing to approve here. <a href={route('findings', run.run_id)}>See the findings</a></Empty>
  if (busy(run)) return <Empty>Waiting for the checks to finish.</Empty>
  const shown = item ? candidates.filter(c => c.finding_id === item) : candidates
  return <>
    <article className="card"><div className="row"><h2>Does the fix work?</h2>
      {bundle && <Badge value={bundle.eligible ? 'HELD' : 'VIOLATED'}/>}</div>
      <p>All proposed rules together, tested on a fresh copy of the same data.</p>
      <Compare before={baseline} after={bundle}/>
    </article>
    {shown.length ? shown.map(c => <article className="card" key={c.candidate_id}>
      <h2>Proposed rule for “{data.findings.find(f => f.finding_id === c.finding_id)?.title ?? c.finding_id}”</h2>
      <PolicyText policy={c.typed_policy}/>
      <p>{c.rationale}</p>{c.open_questions.length > 0 && <p>Open questions: {c.open_questions.join(' ')}</p>}
    </article>) : <Empty>No rule was proposed for this.</Empty>}
    {item && candidates.length > shown.length && <a href={route('remediation', run.run_id)}>Show all proposed rules</a>}
    <article className="card"><h2>Your decision</h2>
      {receipt ? <><p><Badge value={receipt.disposition}/> by {receipt.reviewer_id}, {when(receipt.recorded_at)}</p>
        <p>“{receipt.reason}”</p><small>{receipt.sandbox_activated ? 'The rules are active in the sandbox only.' : 'Nothing was activated.'}</small></>
        : data.allowed_dispositions.length ? <form onSubmit={decide}>
          <p>This covers {plural(candidates.length, 'proposed rule')}. Approving activates {candidates.length === 1 ? 'it' : 'them'} in the sandbox only.</p>
          <label>Reason<textarea name="reason" maxLength={1000} required rows={2}/></label>
          <div className="flex flex-wrap gap-3">{data.allowed_dispositions.map(d =>
            <button key={d} disabled={submitting} value={d} className={d === 'APPROVE' ? 'primary' : ''}>{choices[d]}</button>)}</div>
        </form> : <p>No decision is possible for this run.</p>}
    </article>
  </>
}

export const screens = { overview: Overview, policies: Policies, runs: Runs, findings: Findings, remediation: Remediation }
