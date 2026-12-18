import type { components } from "./contract"
import { ApiError } from "./errors"

type S = components["schemas"]
export type Campaign = S["Campaign"]
export type CampaignConfig = S["CampaignConfig"]
export type CampaignDetail = S["CampaignDetail"]
export type CampaignEvent = S["CampaignEvent"]
export type CampaignStatus = S["CampaignStatus"]
export type CaseResult = S["CaseResult"]
export type Candidate = S["Candidate"]
export type Comparison = S["Comparison"]
export type CreateCampaign = S["CreateCampaign"]
export type Decision = S["Decision"]
export type Disposition = S["Disposition"]
export type Observation = S["Observation"]
export type PolicyCondition = S["PolicyCondition"]
export type Ratio = S["Ratio"]
export type ReviewPacket = S["ReviewPacket"]
export type SubmitDecision = S["SubmitDecision"]
export type Target = S["Target"]
export type User = S["User"]

async function http(path: string, init?: RequestInit): Promise<Response> {
  let res: Response
  try {
    res = await fetch(`/api/v1${path}`, init)
  } catch (e) {
    if (init?.signal?.aborted) throw e
    throw new ApiError("NETWORK", "Cannot reach the Heimdall API. Check that it is running, then try again.")
  }
  if (res.ok) return res
  const body: Partial<S["Error"]> = await res.json().catch(() => ({}))
  throw new ApiError(body.code ?? "INTERNAL", body.message ?? `The API answered with status ${res.status}.`)
}

const get = async <T>(path: string, signal?: AbortSignal): Promise<T> => (await http(path, { signal })).json()
const post = async <T>(path: string, key: string, body: unknown): Promise<T> =>
  (
    await http(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": key },
      body: JSON.stringify(body),
    })
  ).json()

const campaign = (id: string) => `/campaigns/${encodeURIComponent(id)}`

const httpApi = {
  me: (signal?: AbortSignal) => get<User>("/me", signal),
  targets: (signal?: AbortSignal) => get<{ items: Target[] }>("/targets", signal),
  campaigns: (signal?: AbortSignal, before?: string) =>
    get<{ items: Campaign[]; has_more: boolean }>(
      `/campaigns${before ? `?before=${encodeURIComponent(before)}` : ""}`,
      signal,
    ),
  campaign: (id: string, signal?: AbortSignal) => get<CampaignDetail>(campaign(id), signal),
  events: (id: string, after: number, signal?: AbortSignal) =>
    get<{ status: CampaignStatus; items: CampaignEvent[] }>(`${campaign(id)}/events?after=${after}`, signal),
  observations: (id: string, caseId: string, signal?: AbortSignal) =>
    get<{ items: Observation[] }>(`${campaign(id)}/observations?case_id=${encodeURIComponent(caseId)}`, signal),
  report: async (id: string) => (await http(`${campaign(id)}/report`)).text(),
  create: (key: string, body: CreateCampaign) => post<Campaign>("/campaigns", key, body),
  decide: (id: string, key: string, body: SubmitDecision) => post<Decision>(`${campaign(id)}/decision`, key, body),
}

export type Api = typeof httpApi

// `npm run mock` swaps in recorded worker output. The branch is removed from production builds.
export const isMock = import.meta.env.VITE_MOCK === "1"
export const api: Api = isMock ? (await import("./mock")).mockApi : httpApi
