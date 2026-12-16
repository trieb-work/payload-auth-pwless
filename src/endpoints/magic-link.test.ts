import type { PayloadRequest } from 'payload'

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

import {
  cookieValue,
  createMockPayload,
  makeRequest,
  type MockPayload,
} from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import { hashToken } from '../utilities/tokens.js'
import { createMagicLinkEndpoints } from './magic-link.js'

beforeAll(() => {
  vi.stubEnv('PAYLOAD_SECRET', 'test-secret-for-payload-auth-unit-tests-min-32-chars')
})

afterAll(() => {
  vi.unstubAllEnvs()
})

// `minResponseMs` is disabled for most tests so the suite stays fast; the floor
// itself is covered by its own test below. Every other option is left at its
// default, except that the tests deliberately opt in to "any existing user" —
// the *default* is deny (covered in its own describe block).
const baseOptions = resolveOptions({
  access: { allowAllExistingUsers: true },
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
    firstName: 'Alex',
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
      access: { allowAllExistingUsers: true },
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

  it('rate limits sends per email address without becoming an existence oracle', async () => {
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      magicLink: { minResponseMs: 0 },
      rateLimit: { magicLinkRequestPerEmail: { max: 2, windowSeconds: 900 } },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()
    const handlers = endpoints(options)

    const first = await handlers.request(req(h, { email: 'user@example.com' }, '10.0.1.1'))
    const second = await handlers.request(req(h, { email: 'user@example.com' }, '10.0.1.2'))
    const third = await handlers.request(req(h, { email: 'user@example.com' }, '10.0.1.3'))

    // The per-address budget never answers 429: a 429 for an existing address
    // and 200 for an unknown one would be an account enumeration oracle.
    expect([first.status, second.status, third.status]).toEqual([200, 200, 200])
    expect(await third.json()).toEqual(await first.json())
    // Only the two sends that fit the budget went out.
    expect(h.sendEmail).toHaveBeenCalledTimes(2)
    expect(h.store['magic-link-tokens']).toHaveLength(2)
  })

  it('does not let an attacker burn the per-address budget of an unknown address', async () => {
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      magicLink: { minResponseMs: 0 },
      rateLimit: { magicLinkRequestPerEmail: { max: 1, windowSeconds: 900 } },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()
    const handlers = endpoints(options)

    // Two requests for an address that does not exist: nothing is sent, so the
    // per-address counter (which only counts sends) stays untouched.
    await handlers.request(req(h, { email: 'ghost@example.com' }, '10.0.5.1'))
    await handlers.request(req(h, { email: 'ghost2@example.com' }, '10.0.5.1'))

    await handlers.request(req(h, { email: 'user@example.com' }, '10.0.5.1'))

    expect(h.sendEmail).toHaveBeenCalledTimes(1)
  })

  describe('per-address send budget (anti mail-bombing)', () => {
    const limited = resolveOptions({
      access: { allowAllExistingUsers: true },
      magicLink: { minResponseMs: 0 },
      rateLimit: { magicLinkRequestPerEmail: { max: 1, windowSeconds: 900 } },
      serverURL: 'http://localhost:3006',
    })

    async function sendAndGetToken(h: Harness, handlers: ReturnType<typeof endpoints>) {
      await handlers.request(req(h, { email: 'user@example.com' }, '10.0.6.1'))
      const html = String((h.sendEmail.mock.calls[0][0] as { html: string }).html)
      return new URL(/href="([^"]+)"/.exec(html)![1]).searchParams.get('token')!
    }

    it('answers generically and sends nothing once the budget is used up', async () => {
      const h = harness()
      const handlers = endpoints(limited)

      await handlers.request(req(h, { email: 'user@example.com' }, '10.0.6.1'))
      const blocked = await handlers.request(req(h, { email: 'user@example.com' }, '10.0.6.2'))

      expect(blocked.status).toBe(200)
      expect(await blocked.json()).toEqual({ message: expect.any(String), success: true })
      expect(h.sendEmail).toHaveBeenCalledTimes(1)
      expect(h.store['magic-link-tokens']).toHaveLength(1)
    })

    it('leaves the link that was already sent valid until its original expiry', async () => {
      const h = harness()
      const handlers = endpoints(limited)
      const token = await sendAndGetToken(h, handlers)
      const originalExpiry = h.store['magic-link-tokens'][0].expiresAt

      await handlers.request(req(h, { email: 'user@example.com' }, '10.0.6.2'))

      expect(h.store['magic-link-tokens'][0].expiresAt).toBe(originalExpiry)

      const response = await handlers.verify(req(h, { token }, '10.0.6.3'))
      expect(response.status).toBe(200)
    })

    it('never extends a link, however often the budget is hit', async () => {
      const h = harness()
      const handlers = endpoints(limited)
      await sendAndGetToken(h, handlers)

      // Age the link so an extension would be clearly visible.
      const nearExpiry = new Date(Date.now() + 30_000).toISOString()
      h.store['magic-link-tokens'][0].expiresAt = nearExpiry

      for (let attempt = 0; attempt < 5; attempt += 1) {
        await handlers.request(req(h, { email: 'user@example.com' }, `10.0.7.${attempt}`))
      }

      expect(h.store['magic-link-tokens'][0].expiresAt).toBe(nearExpiry)
    })

    it('never revives an expired, not yet swept link', async () => {
      const h = harness()
      const handlers = endpoints(limited)
      const token = await sendAndGetToken(h, handlers)

      const expiredAt = new Date(Date.now() - 1000).toISOString()
      h.store['magic-link-tokens'][0].expiresAt = expiredAt

      // The attacker exhausts the budget; the expired record must stay expired.
      const blocked = await handlers.request(req(h, { email: 'user@example.com' }, '10.0.8.1'))
      expect(blocked.status).toBe(200)
      expect(h.store['magic-link-tokens'][0].expiresAt).toBe(expiredAt)

      const response = await handlers.verify(req(h, { token }, '10.0.8.2'))
      expect(response.status).toBe(401)
    })

    it('signs the token for exactly the configured validity (no grace multiplier)', async () => {
      const h = harness()
      const handlers = endpoints(limited)
      const token = await sendAndGetToken(h, handlers)
      const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')) as {
        exp: number
        iat: number
      }

      expect(claims.exp - claims.iat).toBe(limited.tokens.magicLinkValidity)
    })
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
      access: { allowAllExistingUsers: true },
      magicLink: { minResponseMs: 0 },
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

describe('per-IP limit without a trusted client IP header', () => {
  it('shares one bucket whatever the User-Agent, so rotating it does not reset the limit', async () => {
    // `clientIpHeaders: []` trusts no header at all. Every client then shares one
    // bucket (the documented, safer behaviour) — keying it on the attacker
    // controlled User-Agent would hand out a fresh bucket per request.
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      magicLink: { minResponseMs: 0 },
      rateLimit: { clientIpHeaders: [], magicLinkRequestPerIp: { max: 2, windowSeconds: 900 } },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()
    const handlers = endpoints(options)

    const withAgent = (agent: string, email: string) => {
      const request = req(h, { email }, '10.0.9.1')
      request.headers.set('user-agent', agent)
      return request
    }

    expect((await handlers.request(withAgent('agent-1', 'a@example.com'))).status).toBe(200)
    expect((await handlers.request(withAgent('agent-2', 'b@example.com'))).status).toBe(200)
    expect((await handlers.request(withAgent('agent-3', 'c@example.com'))).status).toBe(429)
    expect((await handlers.request(withAgent('agent-4', 'd@example.com'))).status).toBe(429)
  })

  it('applies the same shared bucket to the verify endpoint', async () => {
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      magicLink: { minResponseMs: 0 },
      rateLimit: { clientIpHeaders: [], magicLinkVerifyPerIp: { max: 1, windowSeconds: 900 } },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()
    const handlers = endpoints(options)

    const withAgent = (agent: string) => {
      const request = req(h, { token: 'not-a-real-token' }, '10.0.9.2')
      request.headers.set('user-agent', agent)
      return request
    }

    expect((await handlers.verify(withAgent('agent-1'))).status).not.toBe(429)
    expect((await handlers.verify(withAgent('agent-2'))).status).toBe(429)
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
      access: { allowAllExistingUsers: true },
      magicLink: { minResponseMs: 0 },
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
      access: { allowAllExistingUsers: true },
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

describe('magic link access rules (secure default)', () => {
  it('denies every request while no access rule is configured', async () => {
    const options = resolveOptions({
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()

    const response = await endpoints(options).request(req(h, { email: 'user@example.com' }))

    // The response must stay generic — the denial is not an oracle.
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({ message: expect.any(String), success: true })
    expect(h.sendEmail).not.toHaveBeenCalled()
    expect(h.store['magic-link-tokens']).toHaveLength(0)
  })

  it('honours an async access.isAllowed callback', async () => {
    const allowed = vi.fn().mockResolvedValue(true)
    const options = resolveOptions({
      access: { isAllowed: allowed },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()

    await endpoints(options).request(req(h, { email: 'user@example.com' }))

    expect(h.sendEmail).toHaveBeenCalledTimes(1)
    expect(allowed).toHaveBeenCalledWith(
      expect.objectContaining({ email: 'user@example.com', method: 'magic-link-request' }),
    )

    const denied = resolveOptions({
      access: { isAllowed: async () => false },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })
    const blocked = harness()

    const response = await endpoints(denied).request(req(blocked, { email: 'user@example.com' }))

    expect(response.status).toBe(200)
    expect(blocked.sendEmail).not.toHaveBeenCalled()
  })

  it('does not self-register an account while allowedRoles is configured', async () => {
    // A prospective account has no roles, so it cannot satisfy a role rule.
    const options = resolveOptions({
      access: { allowedRoles: ['admin'] },
      magicLink: { autoCreateUsers: true, minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()

    await endpoints(options).request(req(h, { email: 'newcomer@example.com' }))

    expect(h.store.users).toHaveLength(1)
    expect(h.sendEmail).not.toHaveBeenCalled()
  })

  it('honours relationship roles through the documented resolver', async () => {
    const options = resolveOptions({
      access: {
        allowedRoles: ['admin'],
        resolveRoles: async ({ user }) => {
          const ids = Array.isArray(user.roles) ? user.roles.map(String) : []
          return ids.includes('role-admin') ? ['admin'] : ['editor']
        },
        roleFields: ['roles'],
      },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })
    const h = harness()
    h.store.users[0].roles = ['role-admin']

    await endpoints(options).request(req(h, { email: 'user@example.com' }))

    expect(h.sendEmail).toHaveBeenCalledTimes(1)
  })
})

describe('magic link verification guards', () => {
  async function issueToken(h: Harness, options = baseOptions): Promise<string> {
    const handlers = endpoints(options)
    await handlers.request(req(h, { email: 'user@example.com' }))
    const emailArgs = h.sendEmail.mock.calls[0][0] as { html: string }
    return new URL(emailArgs.html.match(/href="([^"]+)"/)![1]).searchParams.get('token')!
  }

  it('rejects a link whose token email is no longer the account email', async () => {
    const h = harness()
    const handlers = endpoints()
    const token = await issueToken(h)

    // The address was changed after the link went out (e.g. following a
    // compromise): the old link must not still hand out a session.
    h.store.users[0].email = 'someone-else@example.com'

    const response = await handlers.verify(req(h, { token }, '10.2.0.1'))

    expect(response.status).toBe(401)
    expect(await response.json()).toEqual({ error: expect.stringContaining('invalid') })
    expect(h.store.users[0].sessions ?? []).toHaveLength(0)
  })

  it('re-evaluates magicLink.allowUser when the link is clicked', async () => {
    const h = harness()
    const token = await issueToken(h)

    let allow = true
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      magicLink: {
        allowUser: () => allow,
        minResponseMs: 0,
      },
      serverURL: 'http://localhost:3006',
    })

    allow = false

    const response = await endpoints(options).verify(req(h, { token }, '10.2.1.1'))

    expect(response.status).toBe(401)
    expect(h.store.users[0].sessions ?? []).toHaveLength(0)
  })

  it('re-evaluates access.isAllowed when the link is clicked', async () => {
    const h = harness()
    const token = await issueToken(h)

    const options = resolveOptions({
      access: { isAllowed: async () => false },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })

    const response = await endpoints(options).verify(req(h, { token }, '10.2.2.1'))

    expect(response.status).toBe(401)
    expect(h.store.users[0].sessions ?? []).toHaveLength(0)
  })

  it('runs the access rule for the verify path with the verify method', async () => {
    const h = harness()
    const token = await issueToken(h)

    const isAllowed = vi.fn().mockResolvedValue(true)
    const options = resolveOptions({
      access: { isAllowed },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3006',
    })

    const response = await endpoints(options).verify(req(h, { token }, '10.2.3.1'))

    expect(response.status).toBe(200)
    expect(isAllowed).toHaveBeenCalledWith(expect.objectContaining({ method: 'magic-link-verify' }))
  })
})
