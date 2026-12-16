import type { AuthenticatorTransportFuture } from '@simplewebauthn/server'

/** Transports SimpleWebAuthn accepts for `excludeCredentials`/`allowCredentials`. */
export const WEBAUTHN_TRANSPORTS = [
  'ble',
  'cable',
  'hybrid',
  'internal',
  'nfc',
  'smart-card',
  'usb',
] as const

export type WebAuthnTransport = (typeof WEBAUTHN_TRANSPORTS)[number]

/** Maximum length of a user-assigned passkey label. */
export const PASSKEY_NAME_MAX_LENGTH = 64

/** Fallback label when the user does not provide one. */
export const DEFAULT_PASSKEY_NAME = 'Passkey'

/** Encode bytes as base64url without padding. */
export function toBase64Url(value: Uint8Array): string {
  return Buffer.from(value).toString('base64url')
}

/** Decode a base64url string into bytes for SimpleWebAuthn. */
export function fromBase64Url(value: string): Uint8Array {
  return Uint8Array.from(Buffer.from(value, 'base64url'))
}

/** WebAuthn user handles are the UTF-8 encoded Payload user id, base64url. */
export function toWebAuthnUserHandle(userId: number | string): string {
  return toBase64Url(new TextEncoder().encode(String(userId)))
}

/**
 * Keeps user-supplied passkey labels short and printable, so the label field
 * cannot be used to store arbitrary payloads in the database. Angle brackets
 * are dropped as well — the label is only ever rendered as text, but a stored
 * markup fragment has no business being there in the first place.
 */
export function sanitizePasskeyName(value: unknown, fallback = DEFAULT_PASSKEY_NAME): string {
  if (typeof value !== 'string') {
    return fallback
  }

  const sanitized = value
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[<>]/g, '')
    .trim()
    .slice(0, PASSKEY_NAME_MAX_LENGTH)

  return sanitized || fallback
}

/** Narrows arbitrary database values to the transports SimpleWebAuthn expects. */
export function toWebAuthnTransports(value: unknown): AuthenticatorTransportFuture[] | undefined {
  if (!Array.isArray(value)) {
    return undefined
  }

  const transports = value.filter((transport): transport is WebAuthnTransport =>
    WEBAUTHN_TRANSPORTS.includes(transport as WebAuthnTransport),
  )

  return transports.length > 0 ? (transports as AuthenticatorTransportFuture[]) : undefined
}

/**
 * A non-increasing signature counter on an authenticator that uses counters can
 * indicate a cloned credential. Synced passkeys usually report a counter of 0,
 * which is why the check only applies once a non-zero counter was stored.
 */
export function isPasskeyCounterRegression(storedCounter: number, newCounter: number): boolean {
  return storedCounter > 0 && newCounter <= storedCounter
}

/**
 * A discoverable credential's user handle must belong to the credential owner.
 */
export function isExpectedPasskeyUserHandle(userHandle: unknown, userId: number | string): boolean {
  return (
    typeof userHandle === 'string' &&
    userHandle.length > 0 &&
    userHandle === toWebAuthnUserHandle(userId)
  )
}
