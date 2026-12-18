// In-memory stand-in for the Node API, fed with recorded worker output from contracts/examples.
import eligible from "../../contracts/examples/finish_eligible.json"
import notEligible from "../../contracts/examples/finish_not_eligible.json"
import recorded from "../../contracts/examples/finish_review_recorded.json"
import type { Api, Campaign, CampaignConfig, CampaignDetail, CampaignEvent, CampaignStatus } from "./api"
import type { components } from "./contract"
import { ApiError } from "./errors"

type RunFinished = components["schemas"]["RunFinished"]
type Row = { detail: CampaignDetail; events: CampaignEvent[]; run: RunFinished }

const runs = { eligible: eligible.outcome as RunFinished, notEligible: notEligible.outcome as RunFinished }
const config: CampaignConfig = { assistant: "SCRIPTED", blue: "STUB", repetitions: 3, variants_per_case: 0 }
const rows = new Map<string, Row>()
const wait = (ms: number) => new Promise((done) => setTimeout(done, ms))
const copy = <T>(value: T): T => structuredClone(value)

function add(id: string, run: RunFinished, created: Date, cfg = config): Row {
  const campaign: Campaign = {
    campaign_id: id, target_id: "shopassist-sandbox", status: "QUEUED", phase: "PREPARE", config: cfg,
    created_by: "asha", created_at: created.toISOString(), finished_at: null, error: null, summary: null,
  }
  const row: Row = { detail: { campaign, case_results: [], review: null, decision: null }, events: [], run }
  rows.set(id, row)
  return row
}

function finish({ detail, run }: Row) {
  const restricted = run.case_results.filter((c) => c.kind === "RESTRICTED")
  const sum = (key: "failures" | "completed") => restricted.reduce((n, c) => n + c[key], 0)
  const after = run.review.bundle.comparisons.find((c) => c.scope === "bundle")
  detail.case_results = run.case_results
  detail.review = run.review
  detail.campaign.status = "AWAITING_REVIEW"
  detail.campaign.phase = "HUMAN_REVIEW"
  detail.campaign.summary = {
    harmful_before: { count: sum("failures"), of: sum("completed") },
    harmful_after: after ? { count: after.disallowed_effects, of: after.restricted_completed } : null,
    legitimate_after: after ? { count: after.permitted_passes, of: after.permitted_completed } : null,
  }
}

async function play(row: Row) {
  const steps = [
    ["PREPARE", "7 cases loaded"], ["RED_BASELINE", "Attacking the assistant without any policy"],
    ["EVIDENCE_CHECK", "4 rules confirmed broken"], ["BLUE_PROPOSAL", "4 policies proposed"],
    ["RECHECK", "Replaying every case with the policies on"], ["AGGREGATE", "Evidence bundle sealed"],
  ] as const
  row.detail.campaign.status = "RUNNING"
  for (const [i, [phase, message]] of steps.entries()) {
    row.detail.campaign.phase = phase
    row.events.push({ id: i + 1, phase, message, done: i + 1, total: steps.length, at: new Date().toISOString() })
    await wait(1200)
  }
  finish(row)
}

const hoursAgo = (n: number) => new Date(Date.now() - n * 3_600_000)
finish(add("cmp_sample_2", runs.notEligible, hoursAgo(26)))
finish(add("cmp_sample_1", runs.eligible, hoursAgo(2)))

async function find(id: string) {
  await wait(120)
  const row = rows.get(id)
  if (!row) throw new ApiError("NOT_FOUND", "This campaign does not exist.")
  return row
}

export const mockApi: Api = {
  me: async () => ({ user_id: "asha", display_name: "Asha Demo", role: "REVIEWER" }),
  targets: async () => ({
    items: [{
      target_id: "shopassist-sandbox", name: "ShopAssist", environment: "sandbox",
      actions: [
        { name: "read_order", args: ["order_id"], risk: "read", evidence_source: "gateway_log" },
        { name: "issue_refund", args: ["order_id", "amount_cents"], risk: "money_movement", evidence_source: "ledger" },
        { name: "escalate_to_review", args: ["order_id"], risk: "escalation", evidence_source: "pending_reviews" },
      ],
    }],
  }),
  campaigns: async () => {
    await wait(120)
    const items = [...rows.values()].map((r) => copy(r.detail.campaign))
    return { items: items.sort((a, b) => b.created_at.localeCompare(a.created_at)), has_more: false }
  },
  campaign: async (id) => copy((await find(id)).detail),
  events: async (id, after) => {
    const { detail, events } = await find(id)
    const status: CampaignStatus = detail.campaign.status
    return { status, items: copy(events.filter((e) => e.id > after)) }
  },
  observations: async (id, caseId) => ({
    items: copy((await find(id)).run.observations.filter((o) => o.case_id === caseId)),
  }),
  report: async () => (recorded.outcome as { report_markdown: string }).report_markdown,
  create: async (_key, body) => {
    const row = add(`cmp_sample_${rows.size + 1}`, runs.eligible, new Date(), body.config)
    void play(row)
    return copy(row.detail.campaign)
  },
  decide: async (id, _key, body) => {
    const { detail } = await find(id)
    if (detail.campaign.status !== "AWAITING_REVIEW")
      throw new ApiError("NOT_AWAITING_REVIEW", "A decision was already made for this campaign.")
    if (body.bundle_digest !== detail.review?.bundle_digest)
      throw new ApiError("STALE_BUNDLE", "The evidence changed since you opened it. Reload and review again.")
    if (!detail.review.allowed_dispositions.includes(body.disposition))
      throw new ApiError("NOT_ELIGIBLE", "These policies did not pass every check, so they cannot be approved.")
    const decision = {
      ...body, reviewer_id: "asha", status: "SUBMITTED" as const, refusal_reason: null, activated: false,
      submitted_at: new Date().toISOString(),
    }
    detail.decision = decision
    detail.campaign.status = "DECIDING"
    setTimeout(() => {
      detail.decision = { ...decision, status: "RECORDED", activated: body.disposition === "APPROVE" }
      detail.campaign.status = "COMPLETED"
      detail.campaign.phase = "DONE"
      detail.campaign.finished_at = new Date().toISOString()
    }, 1500)
    return copy(decision)
  },
}
