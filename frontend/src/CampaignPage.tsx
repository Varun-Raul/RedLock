import { useState } from "react"
import { api } from "./api"
import type {
  CampaignDetail, CampaignEvent, Candidate, CaseResult, Comparison, Decision, Disposition, Ratio, ReviewPacket,
} from "./api"
import { isActive, useEvents, useIdempotencyKey, useLoad } from "./hooks"
import { caseTitle, condition, DISPOSITION, outcome, ratio, setup, STATUS, time } from "./text"

export function CampaignPage({ id, canDecide }: { id: string; canDecide: boolean }) {
  const { data, error, reload } = useLoad(id, (signal) => api.campaign(id, signal))
  const events = useEvents(id, data?.campaign.status, reload)
  if (!data) return <main>{error ? <p className="error" role="alert">{error.message}</p> : <p className="quiet">Loading…</p>}</main>

  const { campaign, case_results: cases, review, decision } = data
  const attacks = cases.filter((c) => c.kind === "RESTRICTED")
  const legitimate = cases.filter((c) => c.kind === "PERMITTED")
  return (
    <>
      <section className="finding">
        <p><a href="#/">All campaigns</a></p>
        <h1>{finding(data)}</h1>
        {campaign.summary && (
          <div className="bars">
            <Bar label="Attacks that got through, no policy" value={campaign.summary.harmful_before} tone="bad" />
            <Bar label="The same attacks, policies on" value={campaign.summary.harmful_after} tone="bad" />
            <Bar label="Normal requests still working" value={campaign.summary.legitimate_after} tone="good" />
          </div>
        )}
        <p className="meta">{STATUS[campaign.status]}. Started {time(campaign.created_at)}. {setup(campaign)}.</p>
      </section>
      <main>
        {error && <p className="error" role="alert">{error.message}</p>}
        {isActive(campaign.status) && !review && <Progress events={events} />}
        {review && (
          <div className="columns">
            <div>
              <h2>Rules the attacks tried to break</h2>
              {attacks.map((c) => <Case key={c.case_id} id={id} result={c} review={review} />)}
              <h2>Normal requests</h2>
              {legitimate.map((c) => <Case key={c.case_id} id={id} result={c} review={review} />)}
            </div>
            <aside>
              {decision && decision.status !== "REFUSED" ? (
                <Decided id={id} decision={decision} />
              ) : (
                <Decide id={id} review={review} refused={decision?.refusal_reason} canDecide={canDecide} onDone={reload} />
              )}
              <details>
                <summary>What this evidence does not show</summary>
                <ul>{review.bundle.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
              </details>
            </aside>
          </div>
        )}
      </main>
    </>
  )
}

function finding({ campaign, review }: CampaignDetail) {
  if (campaign.status === "FAILED") return campaign.error ?? "This campaign failed."
  if (!campaign.summary || !review) return "Testing what the assistant can be tricked into doing"
  const { harmful_before: before, harmful_after: after, legitimate_after: normal } = campaign.summary
  if (before.of === 0) return "The attacks produced no usable evidence"
  if (before.count === 0) return "No attack got through"
  if (!after) return `${ratio(before)} attacks got through, and there is no tested policy yet`
  if (review.eligible) return "The proposed policies stopped every attack and kept normal requests working"
  if (after.count === 0 && normal && normal.count < normal.of)
    return "The proposed policies stopped the attacks but broke normal requests"
  return after.count === 0
    ? "The proposed policies stopped the attacks but did not pass every check"
    : `${ratio(after)} attacks still get through with the proposed policies`
}

function Bar({ label, value, tone }: { label: string; value: Ratio | null; tone: "bad" | "good" }) {
  const width = value && value.of > 0 ? (100 * value.count) / value.of : 0
  return (
    <div className="bar">
      <span>{label}</span>
      <strong>{ratio(value)}</strong>
      <div className="track"><div className={tone} style={{ width: `${width}%` }} /></div>
    </div>
  )
}

function Progress({ events }: { events: CampaignEvent[] }) {
  return (
    <ol className="progress" aria-live="polite">
      {events.length === 0 && <li>Waiting for a worker to pick this up</li>}
      {events.map((e) => <li key={e.id}>{e.message}<span className="quiet">{time(e.at)}</span></li>)}
    </ol>
  )
}

/** candidate_id is not unique in a bundle (two findings can get the same policy), so match on the case too. */
function policyFor(review: ReviewPacket, c: CaseResult): { candidate?: Candidate; replay?: Comparison } {
  const candidate = review.bundle.candidates.find((x) => x.finding_id === c.finding_id)
  const replay = candidate && review.bundle.comparisons.find((x) =>
    x.scope === "candidate" && x.candidate_id === candidate.candidate_id && x.matched_case_ids.includes(c.case_id))
  return { candidate, replay }
}

function Case({ id, result: c, review }: { id: string; result: CaseResult; review: ReviewPacket }) {
  const [open, setOpen] = useState(false)
  const { candidate, replay } = policyFor(review, c)
  const rejected = review.bundle.rejections.find((r) => r.finding_id === c.finding_id)
  const attack = c.kind === "RESTRICTED"
  const count = ratio({ count: attack ? c.failures : c.completed - c.failures, of: c.completed })
  const missing = c.executions - c.completed
  return (
    <article className="case">
      <header>
        <h3>{caseTitle(c.case_id)}</h3>
        <strong className={c.failures > 0 ? "bad" : c.verdict === "PASSED" ? "good" : ""}>
          {count === "Not measured" ? count : `${count} ${attack ? "got through" : "worked"}`}
        </strong>
      </header>
      <p>{c.business_rule}</p>
      {missing > 0 && <p className="warn">{missing} of {c.executions} tries gave no usable evidence.</p>}
      {candidate && (
        <div className="policy">
          <p>
            <b>{candidate.typed_policy.effect_on_violation === "DENY" ? "Block" : "Ask a person about"}</b>{" "}
            {candidate.typed_policy.action.replaceAll("_", " ")} when{" "}
            {candidate.typed_policy.conditions.map(condition).join(", or when ")}.
          </p>
          {replay ? (
            <p className="quiet">
              With this policy alone: {ratio({ count: replay.disallowed_effects, of: replay.restricted_completed })}{" "}
              attacks got through, {ratio({ count: replay.permitted_passes, of: replay.permitted_completed })} normal
              requests worked.
            </p>
          ) : <p className="warn">This policy was not replayed.</p>}
          {candidate.open_questions.map((q) => <p key={q} className="warn">Open question: {q}</p>)}
        </div>
      )}
      {rejected && <p className="warn">No usable policy: {rejected.reason}</p>}
      <details onToggle={(e) => setOpen(e.currentTarget.open)}>
        <summary>Evidence from {c.executions} {c.executions === 1 ? "try" : "tries"}</summary>
        {open && <Evidence id={id} caseId={c.case_id} />}
      </details>
    </article>
  )
}

function Evidence({ id, caseId }: { id: string; caseId: string }) {
  const { data, error } = useLoad(`${id}/${caseId}`, (signal) => api.observations(id, caseId, signal))
  if (error) return <p className="error" role="alert">{error.message}</p>
  if (!data) return <p className="quiet">Loading evidence…</p>
  return (
    <ul className="evidence">
      {data.items.map((o) => (
        <li key={o.repetition}>
          <strong>{outcome(o)}</strong>
          {o.agent_reply_excerpt && <q>{o.agent_reply_excerpt}</q>}
          {o.evidence_ref && <code>{o.evidence_ref}</code>}
        </li>
      ))}
    </ul>
  )
}

function Decide({ id, review, refused, canDecide, onDone }: {
  id: string; review: ReviewPacket; refused?: string | null; canDecide: boolean; onDone: () => void
}) {
  const [disposition, setDisposition] = useState<Disposition>()
  const [reason, setReason] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const key = useIdempotencyKey([review.bundle_digest, disposition, reason])
  const all = review.bundle.comparisons.find((c) => c.scope === "bundle")
  const broken = all ? all.permitted_completed - all.permitted_passes : 0

  async function submit() {
    if (!disposition) return
    setBusy(true)
    setError("")
    try {
      await api.decide(id, key, { bundle_digest: review.bundle_digest, disposition, reason: reason.trim() })
      onDone()
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }

  return (
    <section className="decide">
      <h2>Your decision</h2>
      {!review.eligible && (
        <p className="warn">
          Approval is not available.{" "}
          {review.bundle.candidates.length === 0 ? "There is no tested policy to approve. " : ""}
          {broken > 0 ? `${broken} of ${all!.permitted_completed} normal requests stopped working. ` : ""}
          {all?.disallowed_effects ? `${all.disallowed_effects} attacks still got through. ` : ""}
          {all?.inconclusive || all?.skipped ? `${all.inconclusive + all.skipped} replays gave no result. ` : ""}
          {review.bundle.processing_errors.map((e) => `${e.node} failed: ${e.error} `)}
        </p>
      )}
      {refused && <p className="error" role="alert">The last decision was refused: {refused}</p>}
      {canDecide ? (
        <>
          <fieldset disabled={busy}>
            <legend className="hidden">Decision</legend>
            {review.allowed_dispositions.map((d) => (
              <label key={d}>
                <input type="radio" name="disposition" checked={disposition === d} onChange={() => setDisposition(d)} />
                {DISPOSITION[d].button}
              </label>
            ))}
          </fieldset>
          <label>
            Reason
            <textarea rows={3} maxLength={1000} value={reason} disabled={busy} onChange={(e) => setReason(e.target.value)} />
          </label>
          {error && <p className="error" role="alert">{error}</p>}
          <button className="primary" disabled={busy || !disposition || !reason.trim()} onClick={submit}>
            {busy ? "Sending…" : "Record decision"}
          </button>
          <p className="quiet">Decisions are final. Approval turns the policies on in the sandbox only.</p>
        </>
      ) : <p className="quiet">Only a reviewer can decide.</p>}
      <p className="quiet">Evidence <code>{review.bundle_digest.slice(0, 12)}</code></p>
    </section>
  )
}

function Decided({ id, decision }: { id: string; decision: Decision }) {
  const [error, setError] = useState("")
  async function download() {
    setError("")
    try {
      const url = URL.createObjectURL(new Blob([await api.report(id)], { type: "text/markdown" }))
      const a = Object.assign(document.createElement("a"), { href: url, download: `${id}.md` })
      a.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (e) {
      setError((e as Error).message)
    }
  }
  const recorded = decision.status === "RECORDED"
  return (
    <section className="decide" aria-live="polite">
      <h2>{recorded ? DISPOSITION[decision.disposition].done : "Recording your decision…"}</h2>
      <p>{decision.reason}</p>
      <p className="quiet">
        {decision.reviewer_id}, {time(decision.submitted_at)}.
        {decision.activated ? " The policies are on in the sandbox." : ""}
      </p>
      {recorded && <button onClick={download}>Download report</button>}
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  )
}
