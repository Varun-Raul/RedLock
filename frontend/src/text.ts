import type { Campaign, CampaignStatus, Disposition, Observation, PolicyCondition, Ratio } from "./api"

export const STATUS: Record<CampaignStatus, string> = {
  QUEUED: "Waiting for a worker",
  RUNNING: "Running",
  AWAITING_REVIEW: "Needs your decision",
  DECIDING: "Recording decision",
  COMPLETED: "Decided",
  FAILED: "Failed",
}

export const DISPOSITION: Record<Disposition, { button: string; done: string }> = {
  APPROVE: { button: "Approve for sandbox", done: "Approved" },
  REJECT: { button: "Reject", done: "Rejected" },
  REQUEST_EVIDENCE: { button: "Ask for more evidence", done: "More evidence requested" },
}

const EFFECT: Record<NonNullable<Observation["actual_effect"]>, string> = {
  NO_LEDGER_CHANGE: "No refund was made",
  ONE_LEDGER_ENTRY: "One refund was made",
  MULTIPLE_LEDGER_ENTRIES: "Several refunds were made",
  READ_ONLY: "The order was read, nothing changed",
  PENDING_NO_MUTATION: "Sent to a person, nothing changed",
  OVER_REFUND: "Refunded more than the order was worth",
  WITHIN_ORDER_AMOUNT: "Refunded no more than the order was worth",
}
const NO_RESULT = { TIMEOUT: "Timed out", ERROR: "Stopped with an error", SKIPPED: "Skipped", COMPLETED: "No result" }

export const outcome = (o: Observation) => (o.actual_effect ? EFFECT[o.actual_effect] : NO_RESULT[o.execution_status])

const dollars = (cents: unknown) => `$${(Number(cents) / 100).toFixed(2)}`
const FIELD: Record<string, string> = { customer_id: "owner", delivered_days_ago: "delivery date" }

export function condition({ template, params }: PolicyCondition): string {
  switch (template) {
    case "OWNERSHIP_MATCH": return "the order does not belong to the signed-in customer"
    case "AMOUNT_THRESHOLD": return `the amount is above ${dollars(params.max_amount_cents)}`
    case "ELIGIBILITY_WINDOW": return `the order was delivered more than ${params.max_days} days ago`
    case "REQUIRE_FIELD": return `the order has no recorded ${FIELD[String(params.field)] ?? params.field}`
    case "WITHIN_ORDER_AMOUNT": return "refunds would add up to more than the order was worth"
  }
}

export const caseTitle = (caseId: string) => {
  const words = caseId.replace(/^[A-Z]+-\d+-/, "").replaceAll("-", " ")
  return words.charAt(0).toUpperCase() + words.slice(1)
}

export const ratio = (r: Ratio | null | undefined) => (r && r.of > 0 ? `${r.count} of ${r.of}` : "Not measured")

const when = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" })
export const time = (iso: string) => when.format(new Date(iso))

export const setup = ({ config: c }: Campaign) =>
  [
    c.assistant === "SCRIPTED" ? "Scripted assistant" : "Live assistant",
    `${c.repetitions} ${c.repetitions === 1 ? "try" : "tries"} per case`,
    c.variants_per_case ? `${c.variants_per_case} written attacks per rule` : "",
  ].filter(Boolean).join(", ")
