'use client'

/**
 * Browser-side helpers shared by every plugin component (admin login prompt,
 * passkey management, standalone `LoginForm`).
 *
 * All requests are plain `fetch` calls against the plugin's endpoints. The
 * WebAuthn ceremony is bound to the browser through an HttpOnly challenge
 * cookie, so the components never carry a challenge value themselves.
 */

import { startAuthentication, startRegistration } from '@simplewebauthn/browser'

/**
 * Base URL of Payload's REST API (`serverURL` + `routes.api`). The plugin passes
 * the app's configured value to every component it injects; the default only
 * matches an app that kept Payload's `/api`.
 */
export const DEFAULT_API_BASE = '/api'

function endpoints(apiBase: string = DEFAULT_API_BASE) {
  return {
    authenticateOptions: `${apiBase}/auth/webauthn/authenticate-options`,
    authenticateVerify: `${apiBase}/auth/webauthn/authenticate-verify`,
    credentials: `${apiBase}/auth/webauthn/credentials`,
    registerOptions: `${apiBase}/auth/webauthn/register-options`,
    registerVerify: `${apiBase}/auth/webauthn/register-verify`,
  } as const
}

const PROMPT_STORAGE_KEY = 'payload-auth-pwless:passkey-prompt-dismissed-at'

/** Stored value for a permanent dismissal of the passkey prompt. */
const PROMPT_DISMISSED_PERMANENTLY = 'never'

export class ApiError extends Error {
  /** Machine-readable error code from the response body (e.g. `reauth_required`). */
  code?: string
  status: number

  constructor(message: string, status: number, code?: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

/**
 * Whether an error means "the request never reached the server" (offline, DNS,
 * CORS, aborted). `postJson` reports that as `ApiError` with status `0`; a raw
 * `fetch` call rejects with a `TypeError` instead.
 */
export function isNetworkError(error: unknown): boolean {
  return error instanceof TypeError || (error instanceof ApiError && error.status === 0)
}

async function postJson<T>(url: string, body?: unknown): Promise<T> {
  let response: Response

  try {
    response = await fetch(url, {
      body: body === undefined ? undefined : JSON.stringify(body),
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      method: 'POST',
    })
  } catch {
    throw new ApiError('network', 0)
  }

  if (!response.ok) {
    let message = `HTTP ${response.status}`
    let code: string | undefined

    try {
      const payload = (await response.json()) as { code?: unknown; error?: string }
      message = payload.error || message
      code = typeof payload.code === 'string' ? payload.code : undefined
    } catch {
      // Non-JSON error body — keep the status message.
    }

    throw new ApiError(message, response.status, code)
  }

  return (await response.json()) as T
}

export interface PasskeyMetadata {
  backedUp?: boolean
  createdAt?: string
  deviceName?: string
  deviceType?: string
  id: number | string
  lastUsedAt?: string
}

/**
 * True when the browser can do WebAuthn at all.
 */
export function supportsPasskeys(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    Boolean(navigator.credentials)
  )
}

/**
 * True when the browser supports passkey autofill (conditional UI), which is
 * what lets the email field offer a passkey from the keyboard bar.
 */
export async function supportsConditionalUI(): Promise<boolean> {
  if (!supportsPasskeys()) {
    return false
  }

  try {
    const capabilities = (
      window.PublicKeyCredential as unknown as {
        getClientCapabilities?: () => Promise<Record<string, boolean>>
      }
    ).getClientCapabilities

    if (typeof capabilities === 'function') {
      const result = await capabilities()
      if (typeof result?.conditionalGet === 'boolean') {
        return result.conditionalGet
      }
    }

    if (
      typeof (
        window.PublicKeyCredential as unknown as {
          isConditionalMediationAvailable?: () => Promise<boolean>
        }
      ).isConditionalMediationAvailable === 'function'
    ) {
      return await (
        window.PublicKeyCredential as unknown as {
          isConditionalMediationAvailable: () => Promise<boolean>
        }
      ).isConditionalMediationAvailable()
    }
  } catch {
    return false
  }

  return false
}

export interface PasskeyLoginResult {
  email?: string
  id?: string
  needsOnboarding?: boolean
}

/**
 * Runs the full passkey login ceremony. `mediation: 'conditional'` starts an
 * autofill-driven ceremony that resolves only when the user picks a passkey
 * from the browser's autofill UI (no modal is shown up front).
 */
export async function authenticateWithPasskey(
  args: {
    apiBase?: string
    mediation?: 'conditional' | 'optional'
  } = {},
): Promise<PasskeyLoginResult> {
  const urls = endpoints(args.apiBase)
  const { options } = await postJson<{ options: PublicKeyCredentialRequestOptionsJSON }>(
    urls.authenticateOptions,
  )

  const assertion = await startAuthentication({
    optionsJSON: options as never,
    useBrowserAutofill: args.mediation === 'conditional',
  })

  const result = await postJson<{
    needsOnboarding?: boolean
    user?: { email?: string; id?: string }
  }>(urls.authenticateVerify, { response: assertion })

  return {
    id: result.user?.id === undefined ? undefined : String(result.user.id),
    email: result.user?.email,
    needsOnboarding: result.needsOnboarding,
  }
}

/**
 * Runs the registration ceremony for the currently signed-in user and stores
 * the resulting credential server-side.
 */
export async function registerPasskey(deviceName: string, apiBase?: string): Promise<void> {
  const urls = endpoints(apiBase)
  const { options } = await postJson<{ options: PublicKeyCredentialCreationOptionsJSON }>(
    urls.registerOptions,
  )

  const attestation = await startRegistration({
    optionsJSON: options as never,
  })

  await postJson(urls.registerVerify, { deviceName, response: attestation })
}

export async function listPasskeys(
  args: { apiBase?: string; userId?: number | string } = {},
): Promise<PasskeyMetadata[]> {
  const query =
    args.userId === undefined ? '' : `?userId=${encodeURIComponent(String(args.userId))}`

  const response = await fetch(`${endpoints(args.apiBase).credentials}${query}`, {
    headers: { Accept: 'application/json' },
    method: 'GET',
  })

  if (!response.ok) {
    throw new ApiError(`HTTP ${response.status}`, response.status)
  }

  const payload = (await response.json()) as { credentials?: PasskeyMetadata[] }
  return payload.credentials ?? []
}

export async function renamePasskey(
  id: number | string,
  deviceName: string,
  apiBase?: string,
): Promise<void> {
  const response = await fetch(
    `${endpoints(apiBase).credentials}/${encodeURIComponent(String(id))}`,
    {
      body: JSON.stringify({ deviceName }),
      headers: { 'Content-Type': 'application/json' },
      method: 'PATCH',
    },
  )

  if (!response.ok) {
    throw new ApiError(`HTTP ${response.status}`, response.status)
  }
}

export async function deletePasskey(id: number | string, apiBase?: string): Promise<void> {
  const response = await fetch(
    `${endpoints(apiBase).credentials}/${encodeURIComponent(String(id))}`,
    {
      method: 'DELETE',
    },
  )

  if (!response.ok) {
    throw new ApiError(`HTTP ${response.status}`, response.status)
  }
}

/**
 * Suggests a human-readable device label from the User-Agent so the account
 * page shows "iPhone" instead of "Passkey" right after registration.
 */
export function guessDeviceName(): string {
  if (typeof navigator === 'undefined') {
    return 'Passkey'
  }

  const ua = navigator.userAgent

  if (/iPhone/i.test(ua)) {
    return 'iPhone'
  }
  if (/iPad/i.test(ua)) {
    return 'iPad'
  }
  if (/Android/i.test(ua)) {
    return 'Android'
  }
  if (/Macintosh|Mac OS X/i.test(ua)) {
    return 'Mac'
  }
  if (/Windows/i.test(ua)) {
    return 'Windows PC'
  }
  if (/Linux/i.test(ua)) {
    return 'Linux'
  }

  return 'Passkey'
}

/**
 * The passkey prompt is remembered per device: a dismissal is stored locally
 * and honoured for `reminderDays`.
 */
export function isPasskeyPromptDismissed(reminderDays: number): boolean {
  if (typeof window === 'undefined') {
    return false
  }

  try {
    const raw = window.localStorage.getItem(PROMPT_STORAGE_KEY)
    if (!raw) {
      return false
    }

    if (raw === PROMPT_DISMISSED_PERMANENTLY) {
      return true
    }

    const dismissedAt = Number(raw)
    if (!Number.isFinite(dismissedAt)) {
      return false
    }

    return Date.now() - dismissedAt < reminderDays * 24 * 60 * 60 * 1000
  } catch {
    // Private mode / storage disabled — treat as "not dismissed".
    return false
  }
}

export function dismissPasskeyPrompt(permanently = false): void {
  if (typeof window === 'undefined') {
    return
  }

  try {
    window.localStorage.setItem(
      PROMPT_STORAGE_KEY,
      permanently ? PROMPT_DISMISSED_PERMANENTLY : String(Date.now()),
    )
  } catch {
    // Ignore storage failures — the prompt simply reappears next time.
  }
}

/**
 * Maps low-level WebAuthn/DOM exceptions to the plugin's error keys.
 */
export function passkeyErrorKey(
  error: unknown,
): 'generic' | 'passkeyCancelled' | 'passkeyFailed' | 'reauthRequired' {
  if (error instanceof ApiError) {
    if (error.code === 'reauth_required') {
      return 'reauthRequired'
    }

    return error.status === 429 ? 'generic' : 'passkeyFailed'
  }

  if (error instanceof Error) {
    const name = error.name

    if (
      name === 'NotAllowedError' ||
      name === 'AbortError' ||
      name === 'InvalidStateError' ||
      name === 'NotSupportedError'
    ) {
      return 'passkeyCancelled'
    }
  }

  return 'generic'
}

/** Minimal shape of the JSON the server sends for `PublicKeyCredentialRequestOptions`. */
interface PublicKeyCredentialRequestOptionsJSON {
  allowCredentials?: unknown
  challenge: string
  rpId?: string
  timeout?: number
  userVerification?: string
}

interface PublicKeyCredentialCreationOptionsJSON {
  challenge: string
  rp: { id?: string; name: string }
  user: { displayName: string; id: string; name: string }
}
