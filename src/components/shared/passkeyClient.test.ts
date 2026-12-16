import { afterEach, describe, expect, it, vi } from 'vitest'

import {
  ApiError,
  isNetworkError,
  listPasskeys,
  passkeyErrorKey,
  registerPasskey,
} from './passkeyClient.js'

vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn(),
}))

function mockFetch(status: number, body: unknown) {
  const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status }))
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('passkeyClient error codes', () => {
  it('keeps the machine-readable code of a failed POST', async () => {
    mockFetch(401, { code: 'reauth_required', error: 'Please sign in again.' })

    const error = await registerPasskey('Mac').catch((err: unknown) => err)

    expect(error).toBeInstanceOf(ApiError)
    expect((error as ApiError).status).toBe(401)
    expect((error as ApiError).code).toBe('reauth_required')
  })

  it('leaves the code undefined when the body has none', async () => {
    mockFetch(500, { error: 'boom' })

    const error = await registerPasskey('Mac').catch((err: unknown) => err)

    expect((error as ApiError).code).toBeUndefined()
  })

  it('maps reauth_required to its own message key', () => {
    expect(passkeyErrorKey(new ApiError('x', 401, 'reauth_required'))).toBe('reauthRequired')
    expect(passkeyErrorKey(new ApiError('x', 401))).toBe('passkeyFailed')
    expect(passkeyErrorKey(new ApiError('x', 429))).toBe('generic')
  })

  it('rejects listPasskeys on a non-2xx response', async () => {
    mockFetch(403, { error: 'Forbidden' })

    await expect(listPasskeys({ userId: '1' })).rejects.toMatchObject({ status: 403 })
  })
})

describe('isNetworkError', () => {
  it('recognises a rejected fetch (TypeError) and the ApiError postJson maps it to', () => {
    expect(isNetworkError(new TypeError('Failed to fetch'))).toBe(true)
    expect(isNetworkError(new ApiError('network', 0))).toBe(true)
  })

  it('does not treat server answers or other failures as network errors', () => {
    expect(isNetworkError(new ApiError('HTTP 500', 500))).toBe(false)
    expect(isNetworkError(new Error('boom'))).toBe(false)
    expect(isNetworkError(undefined)).toBe(false)
  })
})
