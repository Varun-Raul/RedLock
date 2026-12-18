import type { components } from "./contract"

// Separate from api.ts because api.ts awaits mock.ts, and mock.ts needs this class.
export class ApiError extends Error {
  constructor(
    readonly code: components["schemas"]["Error"]["code"] | "NETWORK",
    message: string,
  ) {
    super(message)
  }
}
