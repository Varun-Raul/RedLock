import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from "react"
import { api } from "./api"
import type { CampaignEvent, CampaignStatus } from "./api"

const POLL_MS = 2000
export const isActive = (s?: CampaignStatus) => s === "QUEUED" || s === "RUNNING" || s === "DECIDING"

/** Loads once per key. Keeps the old value on screen while reloading and cancels when the key changes. */
export function useLoad<T>(key: string, load: (signal: AbortSignal) => Promise<T>) {
  const [state, setState] = useState<{ key: string; data?: T; error?: Error }>({ key })
  const [version, setVersion] = useState(0)
  useEffect(() => {
    const abort = new AbortController()
    load(abort.signal).then(
      (data) => !abort.signal.aborted && setState({ key, data }),
      (error: Error) => !abort.signal.aborted && setState((s) => ({ key, data: s.key === key ? s.data : undefined, error })),
    )
    return () => abort.abort()
    // `load` is a new closure on every render; `key` says when it really changed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, version])
  const reload = useCallback(() => setVersion((v) => v + 1), [])
  return { data: state.key === key ? state.data : undefined, error: state.key === key ? state.error : undefined, reload }
}

/** Runs `tick` now and then every 2 s, one request at a time, and pauses while the tab is hidden. */
export function usePoll(on: boolean, tick: (signal: AbortSignal) => Promise<unknown>) {
  useEffect(() => {
    if (!on) return
    const abort = new AbortController()
    let timer = 0
    const loop = async () => {
      if (!document.hidden) await tick(abort.signal).catch(() => {}) // the next tick retries
      if (!abort.signal.aborted) timer = window.setTimeout(loop, POLL_MS)
    }
    void loop()
    return () => {
      abort.abort()
      clearTimeout(timer)
    }
  }, [on, tick])
}

/** Progress events for one campaign. Calls `onStatus` when the status differs from the one on screen. */
export function useEvents(id: string, status: CampaignStatus | undefined, onStatus: () => void) {
  const [events, setEvents] = useState<CampaignEvent[]>([])
  const last = events.at(-1)?.id ?? 0
  const tick = useCallback(
    async (signal: AbortSignal) => {
      const page = await api.events(id, last, signal)
      if (signal.aborted) return
      if (page.items.length) setEvents((old) => [...old, ...page.items.filter((e) => e.id > (old.at(-1)?.id ?? 0))])
      if (page.status !== status) onStatus()
    },
    [id, last, status, onStatus],
  )
  usePoll(isActive(status), tick)
  return events
}

/** One Idempotency-Key per distinct request body, so pressing the button again after an error is a safe retry. */
export function useIdempotencyKey(body: unknown) {
  const text = JSON.stringify(body)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  return useMemo(() => crypto.randomUUID(), [text])
}

const onHash = (cb: () => void) => {
  addEventListener("hashchange", cb)
  return () => removeEventListener("hashchange", cb)
}
export const useHash = () => useSyncExternalStore(onHash, () => location.hash)
