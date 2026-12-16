import type { PayloadRequest } from 'payload'

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'

import { createMockPayload } from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import { createOAuthEndpoints } from './oauth.js'

beforeAll(() => {
  vi.stubEnv('PAYLOAD_SECRET', 'test-secret-for-payload-auth-unit-tests-min-32-chars')
  vi.stubEnv('GOOGLE_OAUTH_CLIENT_ID', 'test-google-client-id')
  vi.stubEnv('GOOGLE_OAUTH_CLIENT_SECRET', 'test-google-client-secret')
})

afterAll(() => {
  vi.unstubAllEnvs()
})

afterEach(() => {
  vi.restoreAllMocks()
})

const mockOptions = resolveOptions({ serverURL: 'http://localhost:3006' })

/** Extract the nonce cookie that binds an OAuth state to the browser. */
function nonceCookieHeader(response: Response): string {
  const cookie = response.headers
    .getSetCookie()
    .find((entry) => entry.startsWith('payload-auth-oauth-state='))

  if (!cookie) {
    throw new Error('nonce cookie missing')
  }

  return cookie.split(';')[0]
}

function makeReq(
  url: string,
  overrides: { headers?: Record<string, string>; payload?: Record<string, unknown> } = {},
): PayloadRequest {
  return {
    headers: new Headers({ host: 'localhost:3006', ...overrides.headers }),
    payload: {
      logger: { error: vi.fn(), info: vi.fn(), warn: vi.fn() },
      ...overrides.payload,
    },
    routeParams: { provider: 'google' },
    url,
  } as unknown as PayloadRequest
}

describe('createOAuthEndpoints', () => {
  it('should return /auth/oauth/:provider and /auth/oauth/:provider/callback', () => {
    const endpoints = createOAuthEndpoints(mockOptions)
    expect(endpoints.map((e) => e.path)).toEqual([
      '/auth/oauth/:provider',
      '/auth/oauth/:provider/callback',
    ])
    expect(endpoints.every((e) => e.method === 'get')).toBe(true)
  })

  describe('initiate (state signing + returnUrl guard)', () => {
    it('should sign a state param and redirect to the provider authorization URL', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[0].handler

      const req = makeReq('http://localhost:3006/api/auth/oauth/google?returnUrl=/dashboard')
      const response = await handler(req)

      expect(response.status).toBe(302)
      const location = response.headers.get('Location')
      expect(location).toContain('https://accounts.google.com/o/oauth2/v2/auth')

      const params = new URL(location!).searchParams
      expect(params.get('state')).toBeTruthy()
      // The state must be an opaque signed JWT, not the raw returnUrl.
      expect(params.get('state')).not.toContain('/dashboard')
    })

    it('should preserve a safe returnUrl (e.g. /dashboard) through the signed state', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[0].handler
      const callbackHandler = endpoints[1].handler

      const req = makeReq('http://localhost:3006/api/auth/oauth/google?returnUrl=/dashboard')
      const initiateResponse = await handler(req)
      const state = new URL(initiateResponse.headers.get('Location')!).searchParams.get('state')!
      const nonceCookie = nonceCookieHeader(initiateResponse)

      // Feed the signed state back through the callback (short-circuiting before
      // the network calls) to confirm the returnUrl round-trips unchanged and
      // ends up in a same-origin redirect (not further validated here beyond
      // reaching token exchange, which fails fast for a fake code).
      const fetchMock = vi.fn().mockResolvedValue({ ok: false, status: 400 })
      vi.stubGlobal('fetch', fetchMock)

      const callbackReq = makeReq(
        `http://localhost:3006/api/auth/oauth/google/callback?code=fake-code&state=${encodeURIComponent(state)}`,
        { headers: { cookie: nonceCookie } },
      )
      const callbackResponse = await callbackHandler(callbackReq)

      // Token exchange fails (mocked), so it falls back to the oauth_failed
      // redirect — but this proves the state was NOT rejected as invalid.
      expect(callbackResponse.status).toBe(302)
      expect(callbackResponse.headers.get('Location')).toContain('error=oauth_failed')
      expect(callbackResponse.headers.get('Location')).not.toContain('error=invalid_state')
    })

    it('rejects a callback whose state is not bound to this browser (login CSRF)', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const initiateResponse = await endpoints[0].handler(
        makeReq('http://localhost:3006/api/auth/oauth/google?returnUrl=/dashboard'),
      )
      const state = new URL(initiateResponse.headers.get('Location')!).searchParams.get('state')!

      const fetchMock = vi.fn()
      vi.stubGlobal('fetch', fetchMock)

      // Same state, but a different browser: no nonce cookie. Without this check
      // an attacker could hand a victim the callback URL of the attacker's own
      // account and sign the victim into it.
      const callbackResponse = await endpoints[1].handler(
        makeReq(
          `http://localhost:3006/api/auth/oauth/google/callback?code=fake-code&state=${encodeURIComponent(state)}`,
        ),
      )

      expect(callbackResponse.status).toBe(302)
      expect(callbackResponse.headers.get('Location')).toContain('error=invalid_state')
      expect(fetchMock).not.toHaveBeenCalled()
    })

    it('rejects a callback with a tampered nonce', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const initiateResponse = await endpoints[0].handler(
        makeReq('http://localhost:3006/api/auth/oauth/google?returnUrl=/dashboard'),
      )
      const state = new URL(initiateResponse.headers.get('Location')!).searchParams.get('state')!

      const callbackResponse = await endpoints[1].handler(
        makeReq(
          `http://localhost:3006/api/auth/oauth/google/callback?code=fake-code&state=${encodeURIComponent(state)}`,
          { headers: { cookie: 'payload-auth-oauth-state=00000000000000000000000000000000' } },
        ),
      )

      expect(callbackResponse.headers.get('Location')).toContain('error=invalid_state')
    })

    it('should coerce an unsafe protocol-relative returnUrl (//evil.com) to the admin route', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[0].handler

      const req = makeReq('http://localhost:3006/api/auth/oauth/google?returnUrl=//evil.com')
      const response = await handler(req)
      const state = new URL(response.headers.get('Location')!).searchParams.get('state')!

      // Decode the signed JWT payload (base64url, no verification needed for
      // this assertion — we only need to confirm what value was embedded).
      const payloadSegment = state.split('.')[1]
      const decoded = JSON.parse(Buffer.from(payloadSegment, 'base64url').toString('utf8'))
      expect(decoded.returnUrl).toBe('/admin')
    })

    it('should coerce an unsafe absolute returnUrl (http://evil.com) to the admin route', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[0].handler

      const req = makeReq(
        `http://localhost:3006/api/auth/oauth/google?returnUrl=${encodeURIComponent('http://evil.com')}`,
      )
      const response = await handler(req)
      const state = new URL(response.headers.get('Location')!).searchParams.get('state')!

      const payloadSegment = state.split('.')[1]
      const decoded = JSON.parse(Buffer.from(payloadSegment, 'base64url').toString('utf8'))
      expect(decoded.returnUrl).toBe('/admin')
    })

    it('should default returnUrl to the admin route when none is provided', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[0].handler

      const req = makeReq('http://localhost:3006/api/auth/oauth/google')
      const response = await handler(req)
      const state = new URL(response.headers.get('Location')!).searchParams.get('state')!

      const payloadSegment = state.split('.')[1]
      const decoded = JSON.parse(Buffer.from(payloadSegment, 'base64url').toString('utf8'))
      expect(decoded.returnUrl).toBe('/admin')
    })

    it("builds the callback URL and the state cookie path from Payload's API route", async () => {
      const options = resolveOptions({ serverURL: 'http://localhost:3006' })
      options.apiRoute = '/cms-api'

      const response = await createOAuthEndpoints(options)[0].handler(
        makeReq('http://localhost:3006/cms-api/auth/oauth/google'),
      )

      const location = new URL(response.headers.get('Location')!)
      expect(location.searchParams.get('redirect_uri')).toBe(
        'http://localhost:3006/cms-api/auth/oauth/google/callback',
      )
      expect(
        response.headers
          .getSetCookie()
          .find((entry) => entry.startsWith('payload-auth-oauth-state=')),
      ).toContain('Path=/cms-api/auth/oauth')
    })

    it('should return 404 for an unconfigured provider', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[0].handler

      const req = makeReq('http://localhost:3006/api/auth/oauth/facebook')
      req.routeParams = { provider: 'facebook' }
      const response = await handler(req)
      expect(response.status).toBe(404)
    })
  })

  describe('callback (tampered/invalid state)', () => {
    it('should redirect with error=invalid_state for a tampered state param instead of crashing', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[1].handler

      const req = makeReq(
        'http://localhost:3006/api/auth/oauth/google/callback?code=some-code&state=not-a-valid-jwt',
      )
      const response = await handler(req)

      expect(response.status).toBe(302)
      expect(response.headers.get('Location')).toContain('error=invalid_state')
    })

    it('should redirect with error=missing_params when code or state is absent', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[1].handler

      const req = makeReq('http://localhost:3006/api/auth/oauth/google/callback')
      const response = await handler(req)

      expect(response.status).toBe(302)
      expect(response.headers.get('Location')).toContain('error=missing_params')
    })

    it('should redirect with error=oauth_failed when the provider reports an error', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[1].handler

      const req = makeReq(
        'http://localhost:3006/api/auth/oauth/google/callback?error=access_denied',
      )
      const response = await handler(req)

      expect(response.status).toBe(302)
      expect(response.headers.get('Location')).toContain('error=oauth_failed')
    })

    it('does not expire the state cookie on unverified error/missing_params callbacks', async () => {
      const handler = createOAuthEndpoints(mockOptions)[1].handler

      for (const query of ['?error=access_denied', '']) {
        const response = await handler(
          makeReq(`http://localhost:3006/api/auth/oauth/google/callback${query}`),
        )
        expect(response.status).toBe(302)
        expect(response.headers.getSetCookie()).toEqual([])
      }
    })

    it('keeps the state cookie on every rejection before the nonce matched', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const handler = endpoints[1].handler

      // Garbage state: verification throws.
      const garbage = await handler(
        makeReq('http://localhost:3006/api/auth/oauth/google/callback?code=x&state=garbage'),
      )
      expect(garbage.headers.get('Location')).toContain('error=invalid_state')
      expect(garbage.headers.getSetCookie()).toEqual([])

      // Validly signed state from an attacker's own authorize call: the nonce
      // does not match the victim's cookie.
      const attacker = await endpoints[0].handler(
        makeReq('http://localhost:3006/api/auth/oauth/google'),
      )
      const state = new URL(attacker.headers.get('Location')!).searchParams.get('state')!
      const callback = `http://localhost:3006/api/auth/oauth/google/callback?code=x&state=${encodeURIComponent(state)}`

      const noCookie = await handler(makeReq(callback))
      expect(noCookie.headers.get('Location')).toContain('error=invalid_state')
      expect(noCookie.headers.getSetCookie()).toEqual([])

      const wrongNonce = await handler(
        makeReq(callback, { headers: { cookie: 'payload-auth-oauth-state=other' } }),
      )
      expect(wrongNonce.headers.get('Location')).toContain('error=invalid_state')
      expect(wrongNonce.headers.getSetCookie()).toEqual([])

      // Provider mismatch.
      const mismatch = makeReq(callback)
      mismatch.routeParams = { provider: 'github' }
      const github = await handler(mismatch)
      expect(github.headers.getSetCookie()).toEqual([])
    })

    it('expires the state cookie once the nonce matched and a later step fails', async () => {
      const endpoints = createOAuthEndpoints(mockOptions)
      const initiate = await endpoints[0].handler(
        makeReq('http://localhost:3006/api/auth/oauth/google'),
      )
      const state = new URL(initiate.headers.get('Location')!).searchParams.get('state')!
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 400 }))

      const response = await endpoints[1].handler(
        makeReq(
          `http://localhost:3006/api/auth/oauth/google/callback?code=x&state=${encodeURIComponent(state)}`,
          { headers: { cookie: nonceCookieHeader(initiate) } },
        ),
      )

      expect(response.headers.get('Location')).toContain('error=oauth_failed')
      expect(
        response.headers.getSetCookie().some((c) => c.startsWith('payload-auth-oauth-state=;')),
      ).toBe(true)
    })
  })
})

describe('OAuth account creation hardening', () => {
  /**
   * Runs a full callback with a freshly built mock Payload, a real token
   * exchange (mocked HTTP) and a real user-info response.
   */
  async function runCallback(args: {
    options: ReturnType<typeof resolveOptions>
    profile: Record<string, unknown>
    /** Replace the logger methods with spies, to assert on what is logged. */
    spyOnLogger?: boolean
    store: ReturnType<typeof createMockPayload>['store']
    users?: Record<string, unknown>[]
  }) {
    const { payload, store } = createMockPayload()
    vi.spyOn(payload, 'findByID')

    if (args.spyOnLogger) {
      for (const level of ['error', 'info', 'warn'] as const) {
        payload.logger[level] = vi.fn()
      }
    }

    for (const user of args.users ?? []) {
      store.users.push(user as never)
    }

    const options = args.options
    const endpoints = createOAuthEndpoints(options)

    const initiateReq = {
      headers: new Headers({ host: 'localhost:3006' }),
      payload,
      routeParams: { provider: 'google' },
      url: 'http://localhost:3006/api/auth/oauth/google',
    } as unknown as PayloadRequest

    const initiate = await endpoints[0].handler(initiateReq)
    const state = new URL(initiate.headers.get('Location')!).searchParams.get('state')!
    const nonce = nonceCookieHeader(initiate)

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ json: async () => ({ access_token: 'access-token' }), ok: true })
      .mockResolvedValueOnce({ json: async () => args.profile, ok: true })

    vi.stubGlobal('fetch', fetchMock)

    const callbackReq = {
      headers: new Headers({ cookie: nonce, host: 'localhost:3006' }),
      payload,
      routeParams: { provider: 'google' },
      url: `http://localhost:3006/api/auth/oauth/google/callback?code=code&state=${encodeURIComponent(state)}`,
    } as unknown as PayloadRequest

    const response = await endpoints[1].handler(callbackReq)

    return { payload, response, store }
  }

  function optionsWithOAuth(overrides: Parameters<typeof resolveOptions>[0] = {}) {
    return resolveOptions({
      enableOAuth: true,
      oauth: {
        autoCreateUsers: true,
        providers: { google: { clientId: 'client-id', clientSecret: 'client-secret' } },
      },
      serverURL: 'http://localhost:3006',
      ...overrides,
    })
  }

  it('creates an account for a verified provider email when explicitly enabled', async () => {
    const { response, store } = await runCallback({
      options: optionsWithOAuth({ access: { allowAllExistingUsers: true } }),
      profile: { name: 'New Person', email: 'New@Example.com', email_verified: true, sub: 'sub-1' },
      store: {} as never,
    })

    expect(response.status).toBe(302)
    expect(response.headers.get('Location')).toContain('/admin')
    expect(store.users).toHaveLength(1)
    expect(store.users[0].email).toBe('new@example.com')
  })

  it('reads the signed-in account with overrideAccess so a read rule cannot break the login', async () => {
    const { payload, response } = await runCallback({
      options: optionsWithOAuth({ access: { allowAllExistingUsers: true } }),
      profile: { name: 'New Person', email: 'new@example.com', email_verified: true, sub: 'sub-9' },
      store: {} as never,
    })

    expect(response.status).toBe(302)
    expect(response.headers.get('Location')).not.toContain('error=')
    expect(payload.findByID).toHaveBeenCalledWith(
      expect.objectContaining({ collection: 'users', overrideAccess: true }),
    )
  })

  it('never creates an account from an unverified provider email', async () => {
    // Pre-account hijacking: an attacker registers the victim's address with a
    // provider that does not verify it and keeps the social login.
    const { response, store } = await runCallback({
      options: optionsWithOAuth({ access: { allowAllExistingUsers: true } }),
      profile: { name: 'Victim', email: 'victim@example.com', email_verified: false, sub: 'sub-2' },
      store: {} as never,
    })

    expect(response.status).toBe(302)
    expect(response.headers.get('Location')).toContain('error=email_unverified')
    expect(store.users).toHaveLength(0)
  })

  it('runs the access rules BEFORE creating the account', async () => {
    const { response, store } = await runCallback({
      options: optionsWithOAuth({ access: { allowedDomains: ['example.com'] } }),
      profile: { name: 'Evil', email: 'user@evil.test', email_verified: true, sub: 'sub-3' },
      store: {} as never,
    })

    expect(response.status).toBe(302)
    expect(response.headers.get('Location')).toContain('error=not_allowed')
    expect(store.users).toHaveLength(0)
  })

  it('enforces an async access.isAllowed before creating the account', async () => {
    const isAllowed = vi.fn().mockResolvedValue(false)

    const { response, store } = await runCallback({
      options: optionsWithOAuth({ access: { isAllowed } }),
      profile: { name: 'Person', email: 'user@example.com', email_verified: true, sub: 'sub-4' },
      store: {} as never,
    })

    expect(response.headers.get('Location')).toContain('error=not_allowed')
    expect(store.users).toHaveLength(0)
    expect(isAllowed).toHaveBeenCalledWith(
      expect.objectContaining({ email: 'user@example.com', method: 'oauth' }),
    )
  })

  it('runs oauth.allowUser BEFORE creating the account and creates nothing when it denies', async () => {
    const allowUser = vi.fn().mockResolvedValue(false)

    const { response, store } = await runCallback({
      options: optionsWithOAuth({
        access: { allowAllExistingUsers: true },
        oauth: {
          allowUser,
          autoCreateUsers: true,
          providers: { google: { clientId: 'client-id', clientSecret: 'client-secret' } },
        },
      }),
      profile: { name: 'Person', email: 'user@example.com', email_verified: true, sub: 'sub-5' },
      store: {} as never,
    })

    expect(response.headers.get('Location')).toContain('error=not_allowed')
    expect(store.users).toHaveLength(0)
    expect(allowUser).toHaveBeenCalledTimes(1)
    expect(allowUser).toHaveBeenCalledWith(
      expect.objectContaining({ email: 'user@example.com', user: { email: 'user@example.com' } }),
    )
  })

  it('creates the account when oauth.allowUser accepts the prospective user', async () => {
    const allowUser = vi.fn().mockResolvedValue(true)

    const { response, store } = await runCallback({
      options: optionsWithOAuth({
        access: { allowAllExistingUsers: true },
        oauth: {
          allowUser,
          autoCreateUsers: true,
          providers: { google: { clientId: 'client-id', clientSecret: 'client-secret' } },
        },
      }),
      profile: { name: 'Person', email: 'ok@example.com', email_verified: true, sub: 'sub-6' },
      store: {} as never,
    })

    expect(response.headers.get('Location')).not.toContain('error=')
    expect(store.users).toHaveLength(1)
    expect(allowUser).toHaveBeenCalledTimes(2)
  })

  it('still signs in an already linked identity whose provider email is unverified', async () => {
    const { response, store } = await runCallback({
      options: optionsWithOAuth({
        access: { isAllowed: async () => true },
        oauth: {
          autoCreateUsers: false,
          providers: { google: { clientId: 'client-id', clientSecret: 'client-secret' } },
        },
      }),
      profile: { name: 'Vet', email: 'vet@example.com', email_verified: false, sub: 'g-1' },
      store: {} as never,
      users: [
        {
          id: 'user-1',
          email: 'vet@example.com',
          socialAccounts: [{ email: 'vet@example.com', provider: 'google', providerId: 'g-1' }],
        },
      ],
    })

    expect(response.status).toBe(302)
    expect(response.headers.get('Location')).not.toContain('error=')
    expect(
      response.headers.getSetCookie().some((cookie) => cookie.startsWith('payload-token=')),
    ).toBe(true)
    expect(store.users).toHaveLength(1)
  })

  describe('linking a provider identity to an existing account by email', () => {
    const existing = {
      id: 'user-1',
      email: 'member@example.com',
      role: 'admin',
      socialAccounts: [],
    }
    const profile = {
      name: 'Member',
      email: 'member@example.com',
      email_verified: true,
      sub: 'g-new',
    }

    function sessionCookie(response: Response) {
      return response.headers.getSetCookie().some((entry) => entry.startsWith('payload-token='))
    }

    it('does not link by email unless oauth.linkByEmail is enabled', async () => {
      const { response, store } = await runCallback({
        options: optionsWithOAuth({ access: { allowedRoles: ['admin'] } }),
        profile,
        store: {} as never,
        users: [{ ...existing }],
      })

      expect(response.headers.get('Location')).toContain('error=not_allowed')
      expect(sessionCookie(response)).toBe(false)
      expect(store.users[0].socialAccounts).toEqual([])
      // No second account is provisioned for the same address either.
      expect(store.users).toHaveLength(1)
    })

    it('links a verified email after the access rules accepted the login (opt-in)', async () => {
      const { response, store } = await runCallback({
        options: optionsWithOAuth({
          access: { allowedRoles: ['admin'] },
          oauth: {
            linkByEmail: true,
            providers: { google: { clientId: 'client-id', clientSecret: 'client-secret' } },
          },
        }),
        profile,
        store: {} as never,
        users: [{ ...existing }],
      })

      expect(response.headers.get('Location')).not.toContain('error=')
      expect(sessionCookie(response)).toBe(true)
      expect(store.users[0].socialAccounts).toEqual([
        { email: 'member@example.com', provider: 'google', providerId: 'g-new' },
      ])
    })

    it('never leaves a link behind when the access rules deny the login', async () => {
      const { response, store } = await runCallback({
        options: optionsWithOAuth({
          access: { allowedRoles: ['admin'] },
          oauth: {
            linkByEmail: true,
            providers: { google: { clientId: 'client-id', clientSecret: 'client-secret' } },
          },
        }),
        profile,
        store: {} as never,
        users: [{ ...existing, role: 'viewer' }],
      })

      expect(response.headers.get('Location')).toContain('error=not_allowed')
      expect(sessionCookie(response)).toBe(false)
      expect(store.users[0].socialAccounts).toEqual([])
    })

    it('never leaves a link behind when allowUser denies the login', async () => {
      const { response, store } = await runCallback({
        options: optionsWithOAuth({
          access: { allowedRoles: ['admin'] },
          oauth: {
            allowUser: async () => false,
            linkByEmail: true,
            providers: { google: { clientId: 'client-id', clientSecret: 'client-secret' } },
          },
        }),
        profile,
        store: {} as never,
        users: [{ ...existing }],
      })

      expect(response.headers.get('Location')).toContain('error=not_allowed')
      expect(store.users[0].socialAccounts).toEqual([])
    })

    it('never leaves a link behind when issuing the session fails (locked account)', async () => {
      const { response, store } = await runCallback({
        options: optionsWithOAuth({
          access: { allowedRoles: ['admin'] },
          accountLockout: { blockPasswordlessLogins: true },
          oauth: {
            linkByEmail: true,
            providers: { google: { clientId: 'client-id', clientSecret: 'client-secret' } },
          },
        }),
        profile,
        store: {} as never,
        users: [{ ...existing, lockUntil: new Date(Date.now() + 60_000).toISOString() }],
      })

      expect(response.headers.get('Location')).toContain('error=oauth_failed')
      expect(sessionCookie(response)).toBe(false)
      expect(store.users[0].socialAccounts).toEqual([])
    })

    it('never links an unverified provider email, even with linkByEmail', async () => {
      const { response, store } = await runCallback({
        options: optionsWithOAuth({
          access: { allowedRoles: ['admin'] },
          oauth: {
            linkByEmail: true,
            providers: { google: { clientId: 'client-id', clientSecret: 'client-secret' } },
          },
        }),
        profile: { ...profile, email_verified: false },
        store: {} as never,
        users: [{ ...existing }],
      })

      expect(sessionCookie(response)).toBe(false)
      expect(store.users[0].socialAccounts).toEqual([])
    })

    it('does not write the raw email address to the log', async () => {
      const { payload } = await runCallback({
        options: optionsWithOAuth({ access: { allowedRoles: ['admin'] } }),
        profile,
        spyOnLogger: true,
        store: {} as never,
        users: [{ ...existing }],
      })

      const calls = Object.values(payload.logger).flatMap(
        (fn) => (fn as unknown as { mock: { calls: unknown[] } }).mock.calls,
      )

      // Non-vacuous: the rejection itself is logged, just without the address.
      expect(calls.length).toBeGreaterThan(0)
      expect(JSON.stringify(calls)).not.toContain('member@example.com')
    })
  })
})
