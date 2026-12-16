/**
 * Pure state helpers for the passkey management field's load result, kept free
 * of React so they can be unit-tested without a DOM environment.
 */

export type PasskeyLoadFailure = 'failed' | 'forbidden'

/**
 * Classifies a `listPasskeys` rejection. A 403 means the viewer is not
 * permitted to see this user's passkeys (a neutral hint); anything else is a
 * real failure (shown as an error).
 */
export function classifyPasskeyLoadError(error: unknown): PasskeyLoadFailure {
  const status =
    typeof error === 'object' && error !== null ? (error as { status?: unknown }).status : undefined

  return status === 403 ? 'forbidden' : 'failed'
}

export interface PasskeyLoadMessage {
  /** i18n key (without the `payloadAuthPlugin:` prefix) */
  key: 'passkey.loadFailed' | 'passkey.loadForbidden'
  /** `error` renders as a red alert, `neutral` as a muted hint */
  tone: 'error' | 'neutral'
}

export function passkeyLoadMessage(failure: null | PasskeyLoadFailure): null | PasskeyLoadMessage {
  if (failure === null) {
    return null
  }

  return failure === 'forbidden' ?
      { key: 'passkey.loadForbidden', tone: 'neutral' }
    : { key: 'passkey.loadFailed', tone: 'error' }
}
