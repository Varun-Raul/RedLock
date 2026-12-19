import example from '../docs/api-examples.json'
// Inject a same-origin, authenticated request function before this script to use HTTP.
function httpClient(request) {
  async function call(path, data, key) {
    const options = data ? {
      method: 'POST',
      headers: {'Content-Type':'application/json',...(key && {'Idempotency-Key':key})},
      body: JSON.stringify(data)
    } : {}
    const response = await request('/api/v1' + path, options)
    const body = await response.json()
    if (!response.ok) throw new Error(body.message || 'Request failed')
    return body
  }
  return {
    target: () => call('/target'),
    targets: () => call('/targets'),
    choose: source => call('/target',source),
    history: () => call('/runs'),
    start: (data,key) => call('/runs',data,key),
    snapshot: id => call('/runs/' + encodeURIComponent(id)),
    decide: (id,data,key) => call('/runs/' + encodeURIComponent(id) + '/decision',data,key)
  }
}

const busyStates = ['QUEUED','RUNNING']
function mockClient() {
  const storage = 'heimdall.demo.v1'
  const records = JSON.parse(localStorage.getItem(storage) || 'null') || [example.Snapshot]
  const save = () => localStorage.setItem(storage,JSON.stringify(records))
  const phases = ['PREPARE','RED_BASELINE','EVIDENCE_CHECK','BLUE_PROPOSAL','VALIDATION','RECHECK','AGGREGATE']
  function snapshot(id) {
    const record = records.find(item => item.run.run_id === id)
    if (!record) throw new Error('Run unavailable. Return to Overview.')
    const data = structuredClone(record)
    if (data.run.status !== 'QUEUED') return data
    const step = Math.floor((Date.now() - Date.parse(data.run.created_at)) / 1100)
    if (step >= phases.length) {
      record.run.status = 'AWAITING_REVIEW'
      save()
      return structuredClone(record)
    }
    const run = {...example.Run,run_id:id,created_at:data.run.created_at,status:'RUNNING',phase:phases[step]}
    const checks = data.checks.map(check => ({...check,outcome:'PENDING',observed:null,attempts:0,completed:0,violations:0}))
    return {run,checks,findings:[],candidates:[],baseline:null,bundle_comparison:null,
      bundle_digest:null,allowed_dispositions:[],receipt:null,warnings:[]}
  }
  return {
    target: async () => example.Target,
    async targets() {
      const runs = records.map(item => snapshot(item.run.run_id).run)
      const {target_id,name,environment} = example.Target
      return [{target_id,name,environment,source:null,selected:true,runs:runs.length,
        last_run:{...runs[0],confirmed_findings:busyStates.includes(runs[0].status) ? null : runs[0].confirmed_findings}}]
    },
    history: async () => records.slice(0,20).map(item => snapshot(item.run.run_id).run),
    snapshot: async id => snapshot(id),
    async start(input,key) {
      const id = 'run-' + key.slice(0,8)
      if (!records.some(item => item.run.run_id === id)) {
        const item = structuredClone(example.Snapshot)
        Object.assign(item.run,input,{created_at:new Date().toISOString(),run_id:id,status:'QUEUED'})
        records.unshift(item)
        save()
      }
      return {...example.Run,...input,run_id:id,created_at:records.find(r=>r.run.run_id===id).run.created_at}
    },
    async decide(id,data) {
      const current = snapshot(id)
      const item = records.find(entry => entry.run.run_id === id)
      if (current.bundle_digest !== data.bundle_digest || !current.allowed_dispositions.includes(data.disposition))
        throw new Error('Review changed. Refresh the run.')
      item.receipt = {...data,reviewer_id:'demo-reviewer',recorded_at:new Date().toISOString(),
        sandbox_activated:data.disposition==='APPROVE'}
      item.allowed_dispositions = []
      Object.assign(item.run,{status:'COMPLETED',phase:'DONE',finished_at:item.receipt.recorded_at})
      save()
      return item.receipt
    }
  }
}
export const api = window.heimdallRequest ? httpClient(window.heimdallRequest) : mockClient()
