import type { PayloadRequest } from 'payload'

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

import {
  cookieValue,
  createMockPayload,
  makeRequest,
  type MockPayload,
} from '../../tests/helpers/mockPayload'
import { resolveOptions } from '../types'
import { hashToken } from '../utilities/tokens'
import { createMagicLinkEndpoints } from './magic-link'

beforeAll(() => {
  vi.stubEnv('PAYLOAD_SECRET', 'test-secret-for-payload-auth-unit-tests-min-32-chars')
})

afterAll(() => {
  vi.unstubAllEnvs()
})

// `minResponseMs` is disabled for most tests so the suite stays fast; the floor
// itself is covered by its own test below.
const baseOptions = resolveOptions({
  magicLink: { minResponseMs: 0 },
  serverURL: 'http://localhost:3006',
})

function endpoints(options = baseOptions) {
  const created = createMagicLinkEndpoints(options)
  return {
    request: created.find((endpoint) => endpoint.path === '/auth/magic-link/request')!.handler,
    verify: created.find((endpoint) => endpoint.path === '/auth/magic-link/verify')!.handler,
  }
}

interface Harness {
  payload: MockPayload
  sendEmail: ReturnType<typeof vi.fn>
  store: ReturnType<typeof createMockPayload>['store']
}

/**
 * Builds a mock Payload with an existing, allowed user and a working
 * `sendEmail` spy.
 */
function harness(
  args: { email?: string; role?: string; usersAuth?: Record<string, unknown> } = {},
): Harness {
  const email = args.email ?? 'user@example.com'
  const { payload, store } = createMockPayload({ usersAuth: args.usersAuth })

  store.users.push({
    id: 'user-1',
    email,
    firstName: 'Sabine',
    role: args.role ?? 'admin',
  })

  const sendEmail = vi.fn().mockResolvedValue(undefined)
  ;(payload as unknown as { sendEmail: unknown }).sendEmail = sendEmail

  return { payload, sendEmail, store }
}

function req(harnessRef: Harness, body: unknown, ip = '10.0.0.1'): PayloadRequest {
  return makeRequest({
    body,
    headers: { 'x-forwarded-for': ip },
    payload: harnessRef.payload,
  })
}

describe('magic link request', () => {
  it('sends a link for an existing, allowed user and stores only a hash', async () => {
    const h = harness()
    const response = await endpoints().request(req(h, { email: 'user@example.com' }))

    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({
      message: expect.any(String),
      success: true,
    })
    expect(h.sendEmail).toHaveBeenCalledTimes(1)

    const stored = h.store['magic-link-tokens']
    expect(stored).toHaveLength(1)
    expect(stored[0].user).toBe('user-1')
    expect(stored[0].email).toBe('user@example.com')
    expect(stored[0].consumedAt).toBeUndefined()

    // The plaintext token must never be persisted.
    const emailArgs = h.sendEmail.mock.calls[0][0] as { html: string; text: string }
    const token = new URL(emailArgs.html.match(/href="([^"]+)"/)![1]).searchParams.get('token')!
    expect(token.length).toBeGreaterThan(20)
    expect(JSON.stringify(stored[0])).not.toContain(token)
    expect(stored[0].tokenHash).toBe(hashToken(token))
  })

  it('returns an identical response for unknown, disallowed and allowed addresses (no enumeration)', async () => {
    const h = harness()
    const handlers = endpoints()

    const allowed = await handlers.request(req(h, { email: 'user@example.com' }, '10.0.0.1'))
    const unknown = await handlers.request(req(h, { email: 'nobody@example.com' }, '10.0.0.2'))
    const disallowedDomain = await handlers.request(
      req(h, { email: 'user@other-domain.test' }, '10.0.0.3'),
    )

    const bodies = await Promise.all([allowed.json(), unknown.json(), disallowedDomain.json()])

    expect(allowed.status).toBe(200)
    expect(bodies[1]).toEqual(bodies[0])
    expect(bodies[2]).toEqual(bodies[0])
    expect(h.sendEmail).toHaveBeenCalledTimes(1)
  })

  it('honours the role allowlist', async () => {
    const options = resolveOptions({
      access: { allowedRoles: ['admin'] },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })
    const h = harness({ role: 'editor' })
    const handlers = endpoints(options)

    const response = await handlers.request(req(h, { email: 'user@example.com' }))

    expect(response.status).toBe(200)
    expect(h.sendEmail).not.toHaveBeenCalled()
    expect(h.store['magic-link-tokens']).toHaveLength(0)
  })

  it('honours the domain allowlist', async () => {
    const options = resolveOptions({
      access: { allowedDomains: ['example.com'] },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })
    const h = harness({ email: 'user@evil.test' })
    const handlers = endpoints(options)

    await handlers.request(req(h, { email: 'user@evil.test' }))

    expect(h.sendEmail).not.toHaveBeenCalled()
  })

  it('does not create accounts unless autoCreateUsers is explicitly enabled', async () => {
    const h = harness()

    await endpoints().request(req(h, { email: 'newcomer@example.com' }))

    expect(h.store.users).toHaveLength(1)
    expect(h.sendEmail).not.toHaveBeenCalled()
  })

  it('creates an account when autoCreateUsers is enabled', async () => {
    const options = resolveOptions({
      magicLink: { autoCreateUsers: true, minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()
    const handlers = endpoints(options)

    await handlers.request(req(h, { email: 'newcomer@example.com' }))

    expect(h.store.users).toHaveLength(2)
    expect(h.sendEmail).toHaveBeenCalledTimes(1)
  })

  it('rejects malformed input without leaking anything', async () => {
    const h = harness()
    const handlers = endpoints()

    const response = await handlers.request(req(h, { email: 'not-an-email' }))

    expect(response.status).toBe(400)
    expect(h.sendEmail).not.toHaveBeenCalled()
  })

  it('rate limits per email address', async () => {
    const options = resolveOptions({
      rateLimit: { magicLinkRequestPerEmail: { max: 2, windowSeconds: 900 } },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()
    const handlers = endpoints(options)

    const first = await handlers.request(req(h, { email: 'user@example.com' }, '10.0.1.1'))
    const second = await handlers.request(req(h, { email: 'user@example.com' }, '10.0.1.2'))
    const third = await handlers.request(req(h, { email: 'user@example.com' }, '10.0.1.3'))

    expect(first.status).toBe(200)
    expect(second.status).toBe(200)
    expect(third.status).toBe(429)
  })

  it('can hold a response floor so timing does not leak existence', async () => {
    const options = resolveOptions({
      magicLink: { minResponseMs: 120 },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()
    const handlers = endpoints(options)

    const startedAt = Date.now()
    await handlers.request(req(h, { email: 'nobody@example.com' }, '10.0.3.1'))
    const elapsed = Date.now() - startedAt

    expect(elapsed).toBeGreaterThanOrEqual(110)
    expect(h.sendEmail).not.toHaveBeenCalled()
  })

  it('rate limits per client IP', async () => {
    const options = resolveOptions({
      rateLimit: { magicLinkRequestPerIp: { max: 1, windowSeconds: 900 } },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()
    const handlers = endpoints(options)

    await handlers.request(req(h, { email: 'a@example.com' }, '10.0.2.1'))
    const blocked = await handlers.request(req(h, { email: 'b@example.com' }, '10.0.2.1'))

    expect(blocked.status).toBe(429)
  })
})

describe('magic link verification', () => {
  async function requestToken(h: Harness, options = baseOptions): Promise<string> {
    const handlers = endpoints(options)
    await handlers.request(req(h, { email: 'user@example.com' }))
    const emailArgs = h.sendEmail.mock.calls[0][0] as { html: string }
    return new URL(emailArgs.html.match(/href="([^"]+)"/)![1]).searchParams.get('token')!
  }

  it('consumes the token and creates a native Payload session', async () => {
    const h = harness()
    const handlers = endpoints()
    const token = await requestToken(h)

    const response = await handlers.verify(req(h, { token }, '10.1.0.1'))

    expect(response.status).toBe(200)
    const body = (await response.json()) as { user: { id: string } }
    expect(body.user.id).toBe('user-1')

    const cookies = response.headers.getSetCookie()
    const sessionCookie = cookies.find((cookie) => cookie.startsWith('payload-token='))
    expect(sessionCookie).toBeDefined()
    expect(sessionCookie).toContain('HttpOnly')
    expect(sessionCookie).toContain('Path=/')
    expect(sessionCookie).toContain('SameSite=Lax')

    // Native session bookkeeping: the sid is in the user's sessions array.
    const sessions = h.store.users[0].sessions as { id: string }[]
    expect(Array.isArray(sessions)).toBe(true)
    expect(sessions).toHaveLength(1)

    // The cookie carries a Payload-native JWT whose `sid` matches the stored
    // session — that is what makes refresh and logout work unchanged.
    const accessToken = cookieValue(sessionCookie!, 'payload-token')!
    const claims = JSON.parse(
      Buffer.from(accessToken.split('.')[1], 'base64url').toString('utf8'),
    ) as { collection?: string; email?: string; id?: string; sid?: string }

    expect(claims.id).toBe('user-1')
    expect(claims.collection).toBe('users')
    expect(claims.email).toBe('user@example.com')
    expect(claims.sid).toBe(sessions[0].id)
  })

  it('rejects a replayed token (single use)', async () => {
    const h = harness()
    const handlers = endpoints()
    const token = await requestToken(h)

    const first = await handlers.verify(req(h, { token }, '10.1.1.1'))
    const replay = await handlers.verify(req(h, { token }, '10.1.1.2'))

    expect(first.status).toBe(200)
    expect(replay.status).toBe(401)
    expect(await replay.json()).toEqual({ error: expect.stringContaining('invalid') })
  })

  it('rejects an expired token', async () => {
    const options = resolveOptions({
      serverURL: 'http://localhost:3006',
      tokens: { magicLinkValidity: 900 },
    })
    const h = harness()
    const handlers = endpoints(options)
    const token = await requestToken(h, options)

    // Age the stored record past its expiry.
    h.store['magic-link-tokens'][0].expiresAt = new Date(Date.now() - 1000).toISOString()

    const response = await handlers.verify(req(h, { token }, '10.1.2.1'))

    expect(response.status).toBe(401)
  })

  it('rejects a malformed token with a 400', async () => {
    const h = harness()
    const handlers = endpoints()
    await requestToken(h)

    const response = await handlers.verify(req(h, { token: 'garbage' }, '10.1.3.1'))

    expect(response.status).toBe(400)
  })

  it('rejects a well-formed but invalid token with the generic error', async () => {
    const h = harness()
    const handlers = endpoints()
    await requestToken(h)

    const response = await handlers.verify(req(h, { token: 'not.a.token' }, '10.1.3.2'))

    expect(response.status).toBe(401)
    expect(await response.json()).toEqual({ error: expect.stringContaining('invalid') })
  })

  it('rejects a valid token whose user lost access in the meantime', async () => {
    const h = harness({ role: 'editor' })
    const options = resolveOptions({
      access: { allowedRoles: ['admin'] },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })

    // Issue the token with the role still granted, then remove the role.
    const permissive = resolveOptions({
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })
    const token = await requestToken(h, permissive)

    const handlers = endpoints(options)
    const response = await handlers.verify(req(h, { token }, '10.1.4.1'))

    expect(response.status).toBe(401)
    expect(h.store.users[0].sessions ?? []).toHaveLength(0)
  })

  it('rejects a magic link token that is used as an access token', async () => {
    const h = harness()
    const token = await requestToken(h)

    // Unrelated endpoint: the signing keys are purpose-bound, so a magic link
    // token can never be mistaken for a Payload auth token.
    const { jwtVerify } = await import('jose')
    const { createHash } = await import('crypto')
    const payloadAuthKey = new TextEncoder().encode(String(h.payload.secret))
    const sameKey = createHash('sha256')
      .update(`${String(h.payload.secret)}:magic-link`)
      .digest()
    const otherKey = createHash('sha256').update('other-purpose-key').digest()

    await expect(jwtVerify(token, sameKey)).resolves.toBeDefined()
    await expect(jwtVerify(token, otherKey)).rejects.toThrow()
    await expect(jwtVerify(token, payloadAuthKey)).rejects.toThrow()
  })
})
