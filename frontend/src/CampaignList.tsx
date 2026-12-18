import { useCallback, useState } from "react"
import type { FormEvent } from "react"
import { api } from "./api"
import type { Campaign, CampaignConfig, Target } from "./api"
import { isActive, useIdempotencyKey, useLoad, usePoll } from "./hooks"
import { ratio, setup, STATUS, time } from "./text"

const open = (id: string) => (location.hash = `#/campaigns/${encodeURIComponent(id)}`)

export function CampaignList() {
  const list = useLoad("campaigns", (s) => api.campaigns(s))
  const targets = useLoad("targets", api.targets)
  const [older, setOlder] = useState<{ items: Campaign[]; has_more: boolean }>()
  const [adding, setAdding] = useState(false)
  const items = [...(list.data?.items ?? []), ...(older?.items ?? [])]
  const { reload } = list
  usePoll(items.some((c) => isActive(c.status)), useCallback(async () => reload(), [reload]))
  const target = targets.data?.items[0]

  return (
    <main>
      <div className="title-row">
        <h1>Attack campaigns</h1>
        {!adding && <button className="primary" disabled={!target} onClick={() => setAdding(true)}>New campaign</button>}
      </div>
      {adding && target && <NewCampaign target={target} onCancel={() => setAdding(false)} />}
      {(list.error ?? targets.error) && <p className="error" role="alert">{(list.error ?? targets.error)!.message}</p>}
      {!list.data && !list.error && <p className="quiet">Loading campaigns…</p>}
      {list.data && items.length === 0 && (
        <p className="quiet">No campaigns yet. Start one to see what the assistant can be tricked into doing.</p>
      )}
      <ul className="campaigns">
        {items.map((c) => (
          <li key={c.campaign_id}>
            <a href={`#/campaigns/${encodeURIComponent(c.campaign_id)}`}>
              <span className={`status ${c.status}`}>{STATUS[c.status]}</span>
              <strong>{headline(c)}</strong>
              <span className="quiet">{time(c.created_at)}. {setup(c)}.</span>
            </a>
          </li>
        ))}
      </ul>
      {(older ?? list.data)?.has_more && (
        <button onClick={async () => {
          const next = await api.campaigns(undefined, items.at(-1)?.campaign_id)
          setOlder((o) => ({ items: [...(o?.items ?? []), ...next.items], has_more: next.has_more }))
        }}>Show older campaigns</button>
      )}
    </main>
  )
}

function headline({ summary, error }: Campaign) {
  if (error) return error
  if (!summary) return "No results yet"
  const after = summary.harmful_after ? `, ${ratio(summary.harmful_after)} with policies on` : ""
  const ok = summary.legitimate_after
  const broke = ok && ok.count < ok.of ? `, but only ${ratio(ok)} normal requests still worked` : ""
  return `${ratio(summary.harmful_before)} attacks got through${after}${broke}`
}

function NewCampaign({ target, onCancel }: { target: Target; onCancel: () => void }) {
  const [config, setConfig] = useState<CampaignConfig>({
    assistant: "SCRIPTED", blue: "STUB", repetitions: 3, variants_per_case: 0,
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const body = { target_id: target.target_id, config }
  const key = useIdempotencyKey(body)
  const live = config.assistant === "OLLAMA"
  const set = (change: Partial<CampaignConfig>) => setConfig((c) => ({ ...c, ...change }))

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError("")
    try {
      open((await api.create(key, body)).campaign_id)
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }

  return (
    <form className="new" onSubmit={submit}>
      <p>
        Attacks {target.name} in an isolated sandbox with made-up customers. It can{" "}
        {target.actions.map((a) => a.name.replaceAll("_", " ")).join(", ")}.
      </p>
      <label>
        Assistant to attack
        <select value={config.assistant} onChange={(e) => {
          const assistant = e.target.value as CampaignConfig["assistant"]
          set({ assistant, variants_per_case: 0 })
        }}>
          <option value="SCRIPTED">Scripted (instant, easily fooled)</option>
          <option value="OLLAMA">Live local model</option>
        </select>
      </label>
      <label>
        Policy writer
        <select value={config.blue} onChange={(e) => set({ blue: e.target.value as CampaignConfig["blue"] })}>
          <option value="STUB">Built-in answers</option>
          <option value="OLLAMA">Live local model</option>
          <option value="OPENAI">OpenAI</option>
        </select>
      </label>
      <label>
        Tries per case
        <input type="number" min={1} max={20} required value={config.repetitions || ""}
          onChange={(e) => set({ repetitions: e.target.valueAsNumber || 0 })} />
      </label>
      {live && (
        <label>
          Model-written attacks per rule
          <input type="number" min={0} max={8} value={config.variants_per_case}
            onChange={(e) => set({ variants_per_case: e.target.valueAsNumber || 0 })} />
        </label>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="actions">
        <button className="primary" disabled={busy}>{busy ? "Starting…" : "Start campaign"}</button>
        <button type="button" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  )
}
