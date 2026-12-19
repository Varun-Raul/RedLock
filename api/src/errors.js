// The dashboard shows `message` as is, so write it for the user.
export class ApiError extends Error {
  constructor(status, code, message) {
    super(message)
    this.status = status
    this.code = code
  }
}
export const invalid = message => new ApiError(400, 'INVALID_INPUT', message)
export const notFound = message => new ApiError(404, 'NOT_FOUND', message)
export const conflict = (code, message) => new ApiError(409, code, message)
