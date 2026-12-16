import type { PayloadRequest } from 'payload'

import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('@simplewebauthn/server', () => ({
  generateAuthenticationOptions: vi.fn(),
  generateRegistrationOptions: vi.fn(),
  verifyAuthenticationResponse: vi.fn(),
  verifyRegistrationResponse: vi.fn(),
}))

import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server'

import {
  cookieValue,
  createMockPayload,
  makeRequest,
  type MockDoc,
  type MockPayload,
} from '../../tests/helpers/mockPayload'
import { CHALLENGE_COOKIE_NAME, resolveOptions } from '../types'
import { toWebAuthnUserHandle } from '../utilities/webauthnHelpers'
import { createWebAuthnEndpoints } from './webauthn'

beforeAll(() => {
  vi.stubEnv('PAYLOAD_SECRET', 'test-secret-for-payload-auth-unit-tests-min-32-chars')
})

afterAll(() => {
  vi.unstubAllEnvs()
})

const SERVER_URL = 'http://localhost:3006'
// Tests opt in to "any existing user" explicitly: the plugin default is deny.
const baseOptions = resolveOptions({
  access: { allowAllExistingUsers: true },
  serverURL: SERVER_URL,
})

function endpoints(options = baseOptions) {
  const created = createWebAuthnEndpoints(options, 'webauthn-credentials')
  const byPath = (path: string, method: string) =>
    created.find((endpoint) => endpoint.path === path && endpoint.method === method)!.handler
  return {
    authenticateOptions: byPath('/auth/webauthn/authenticate-options', 'post'),
    authenticateVerify: byPath('/auth/webauthn/authenticate-verify', 'post'),
    credentials: byPath('/auth/webauthn/credentials', 'get'),
    deleteCredential: byPath('/auth/webauthn/credentials/:id', 'delete'),
    registerOptions: byPath('/auth/webauthn/register-options', 'post'),
    registerVerify: byPath('/auth/webauthn/register-verify', 'post'),
    renameCredential: byPath('/auth/webauthn/credentials/:id', 'patch'),
  }
}

interface Harness {
  payload: MockPayload
  sendEmail: ReturnType<typeof vi.fn>
  store: ReturnType<typeof createMockPayload>['store']
  user: Record<string, unknown>
}

/** A stored Payload session, as `addSessionToUser` writes it. */
function session(ageSeconds = 0, id = 'session-1') {
  return {
    id,
    createdAt: new Date(Date.now() - ageSeconds * 1000).toISOString(),
    expiresAt: new Date(Date.now() + 7200_000).toISOString(),
  }
}

function harness(
  args: { role?: string; sessionAgeSeconds?: number; users?: MockDoc[] } = {},
): Harness {
  const { payload, store } = createMockPayload()
  const sendEmail = vi.fn().mockResolvedValue(undefined)
  ;(payload as unknown as { sendEmail: unknown }).sendEmail = sendEmail

  const user = {
    // Payload sets `collection` on every authenticated user; the plugin checks
    // it to avoid cross-collection id confusion.
    id: 'user-1',
    // Set by Payload's JWT strategy from the token's `sid`.
    name: 'Alex Admin',
    _sid: 'session-1',
    collection: 'users',
    email: 'member@example.com',
    firstName: 'Alex',
    role: args.role ?? 'admin',
    // Passkey registration requires a recent authentication.
    sessions: [session(args.sessionAgeSeconds ?? 0)],
  }

  store.users.push(user, ...(args.users ?? []))

  return { payload, sendEmail, store, user }
}

function request(
  h: Harness,
  args: {
    body?: unknown
    headers?: Record<string, string>
    ip?: string
    routeParams?: Record<string, string>
    url?: string
    user?: null | Record<string, unknown>
  } = {},
): PayloadRequest {
  return makeRequest({
    body: args.body,
    headers: {
      'x-forwarded-for': args.ip ?? '10.9.9.1',
      ...(args.headers ?? {}),
    },
    payload: h.payload,
    reqUser: args.user === undefined ? h.user : args.user,
    routeParams: args.routeParams,
    url: args.url,
  })
}

/**
 * Sessions that were created by the code under test — the seeded step-up
 * session is not a login.
 */
function loginSessions(h: Harness): { id: string }[] {
  return ((h.store.users[0].sessions ?? []) as { id: string }[]).filter(
    (entry) => entry.id !== 'session-1',
  )
}

function challengeCookieId(response: Response): string {
  const cookies = response.headers.getSetCookie()
  const cookie = cookies.find((entry) => entry.startsWith(`${CHALLENGE_COOKIE_NAME}=`))
  if (!cookie) {
    throw new Error('challenge cookie missing')
  }
  return cookieValue(cookie, CHALLENGE_COOKIE_NAME)!
}

function challengeHeaders(id: string, extra: Record<string, string> = {}): Record<string, string> {
  return { cookie: `${CHALLENGE_COOKIE_NAME}=${id}`, ...extra }
}

beforeEach(() => {
  vi.mocked(generateRegistrationOptions).mockReset()
  vi.mocked(generateAuthenticationOptions).mockReset()
  vi.mocked(verifyRegistrationResponse).mockReset()
  vi.mocked(verifyAuthenticationResponse).mockReset()

  vi.mocked(generateRegistrationOptions).mockResolvedValue({
    challenge: 'registration-challenge',
    rp: { id: 'localhost', name: 'Test' },
    user: { id: 'dXNlci0x', name: 'member@example.com', displayName: 'Alex' },
  } as never)

  vi.mocked(generateAuthenticationOptions).mockResolvedValue({
    challenge: 'authentication-challenge',
    rpId: 'localhost',
  } as never)

  vi.mocked(verifyRegistrationResponse).mockResolvedValue({
    registrationInfo: {
      aaguid: '00000000-0000-0000-0000-000000000000',
      credential: {
        id: 'credential-1',
        counter: 0,
        publicKey: new Uint8Array([1, 2, 3]),
        transports: ['internal'],
      },
      credentialBackedUp: false,
      credentialDeviceType: 'singleDevice',
      credentialType: 'public-key',
    },
    verified: true,
  } as never)

  vi.mocked(verifyAuthenticationResponse).mockResolvedValue({
    authenticationInfo: {
      credentialBackedUp: false,
      credentialDeviceType: 'singleDevice',
      credentialID: 'credential-1',
      newCounter: 1,
      origin: SERVER_URL,
      rpID: 'localhost',
      userVerified: true,
    },
    verified: true,
  } as never)
})

describe('passkey registration', () => {
  it('requires an authenticated session', async () => {
    const h = harness()
    const handlers = endpoints()

    const response = await handlers.registerOptions(request(h, { user: null }))

    expect(response.status).toBe(401)
    expect(generateRegistrationOptions).not.toHaveBeenCalled()
  })

  it('rejects an untrusted Origin header', async () => {
    const h = harness()
    const handlers = endpoints()

    const response = await handlers.registerOptions(
      request(h, { headers: { origin: 'https://evil.test' } }),
    )

    expect(response.status).toBe(403)
  })

  it('applies the role allowlist', async () => {
    const options = resolveOptions({
      access: { allowedRoles: ['admin'] },
      serverURL: SERVER_URL,
    })
    const h = harness({ role: 'editor' })
    const handlers = endpoints(options)

    const response = await handlers.registerOptions(request(h))

    expect(response.status).toBe(403)
    expect(generateRegistrationOptions).not.toHaveBeenCalled()
  })

  it('stores the challenge server-side, bound to the session user', async () => {
    const h = harness()
    const handlers = endpoints()

    const response = await handlers.registerOptions(request(h))

    expect(response.status).toBe(200)
    expect(h.store['webauthn-challenges']).toHaveLength(1)
    expect(h.store['webauthn-challenges'][0].type).toBe('registration')
    expect(h.store['webauthn-challenges'][0].user).toBe('user-1')
    expect(challengeCookieId(response)).toBe(String(h.store['webauthn-challenges'][0].id))
  })

  it("scopes the challenge cookie below Payload's configured API route", async () => {
    const h = harness()
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      serverURL: SERVER_URL,
    })
    options.apiRoute = '/cms-api'

    const response = await endpoints(options).registerOptions(request(h))
    const cookie = response.headers
      .getSetCookie()
      .find((entry) => entry.startsWith(`${CHALLENGE_COOKIE_NAME}=`))

    expect(cookie).toContain('Path=/cms-api/auth/webauthn')
    expect(cookie).not.toContain('Path=/api/')
  })

  it('refuses to create more passkeys than the configured maximum', async () => {
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      serverURL: SERVER_URL,
      webauthn: { maxPerUser: 1 },
    })
    const h = harness()
    h.store['webauthn-credentials'].push({ id: 'cred-1', credentialID: 'existing', user: 'user-1' })

    const handlers = endpoints(options)
    const response = await handlers.registerOptions(request(h))

    expect(response.status).toBe(409)
  })
})

describe('passkey registration verification', () => {
  it('attaches the credential to the SESSION user, not to a userId from the body', async () => {
    const h = harness({
      users: [{ id: 'user-victim', email: 'victim@example.com', role: 'admin' }],
    })
    const handlers = endpoints()

    const optionsResponse = await handlers.registerOptions(request(h))
    const challengeId = challengeCookieId(optionsResponse)

    const response = await handlers.registerVerify(
      request(h, {
        body: {
          // The v0.2.0 account-takeover vector: a foreign account id in the body.
          deviceName: 'Attacker phone',
          response: { id: 'credential-1' },
          userId: 'user-victim',
        },
        headers: challengeHeaders(challengeId),
      }),
    )

    expect(response.status).toBe(200)
    expect(h.store['webauthn-credentials']).toHaveLength(1)
    expect(h.store['webauthn-credentials'][0].user).toBe('user-1')
    expect(h.store['webauthn-credentials'][0].user).not.toBe('user-victim')
  })

  it('rejects a replayed registration attestation', async () => {
    const h = harness()
    const handlers = endpoints()

    const optionsResponse = await handlers.registerOptions(request(h))
    const challengeId = challengeCookieId(optionsResponse)
    const body = { deviceName: 'Phone', response: { id: 'credential-1' } }

    const first = await handlers.registerVerify(
      request(h, { body, headers: challengeHeaders(challengeId) }),
    )
    const replay = await handlers.registerVerify(
      request(h, { body, headers: challengeHeaders(challengeId) }),
    )

    expect(first.status).toBe(200)
    expect(replay.status).toBe(400)
    expect(h.store['webauthn-credentials']).toHaveLength(1)
  })

  it("rejects a challenge that belongs to another user's session", async () => {
    const other = {
      id: 'user-2',
      _sid: 'session-2',
      collection: 'users',
      email: 'other@example.com',
      role: 'admin',
      sessions: [session(0, 'session-2')],
    }
    const h = harness({ users: [other as MockDoc] })
    const handlers = endpoints()

    const optionsResponse = await handlers.registerOptions(request(h))
    const challengeId = challengeCookieId(optionsResponse)

    // The same browser, but now authenticated as somebody else.
    const response = await handlers.registerVerify(
      request(h, {
        body: { response: { id: 'credential-1' } },
        headers: challengeHeaders(challengeId),
        user: other,
      }),
    )

    expect(response.status).toBe(400)
    expect(h.store['webauthn-credentials']).toHaveLength(0)
  })

  it('rejects a session from another auth collection', async () => {
    const h = harness()
    const handlers = endpoints()

    const response = await handlers.registerOptions(
      request(h, {
        // Same numeric/string id, different collection: without the collection
        // check this would attach a credential to the users document with the
        // same id.
        user: { id: 'user-1', collection: 'customers', email: 'shopper@example.com' },
      }),
    )

    expect(response.status).toBe(401)
    expect(h.store['webauthn-challenges']).toHaveLength(0)
  })

  it('rejects a missing challenge cookie', async () => {
    const h = harness()
    const handlers = endpoints()

    const response = await handlers.registerVerify(
      request(h, { body: { response: { id: 'credential-1' } } }),
    )

    expect(response.status).toBe(400)
  })

  it('sanitizes the device label', async () => {
    const h = harness()
    const handlers = endpoints()

    const optionsResponse = await handlers.registerOptions(request(h))
    const challengeId = challengeCookieId(optionsResponse)

    await handlers.registerVerify(
      request(h, {
        body: { deviceName: `  <script>alert(1)</script>\u0000iPhone  `, response: { id: 'c' } },
        headers: challengeHeaders(challengeId),
      }),
    )

    const stored = String(h.store['webauthn-credentials'][0].deviceName)
    expect(stored).not.toContain('<script>')
    expect(stored.length).toBeLessThanOrEqual(64)
  })

  it('sends a passkey-added security notification', async () => {
    const h = harness()
    const handlers = endpoints()

    const optionsResponse = await handlers.registerOptions(request(h))
    const challengeId = challengeCookieId(optionsResponse)

    await handlers.registerVerify(
      request(h, {
        body: { deviceName: 'iPhone', response: { id: 'credential-1' } },
        headers: challengeHeaders(challengeId),
      }),
    )

    expect(h.sendEmail).toHaveBeenCalledTimes(1)
    const email = h.sendEmail.mock.calls[0][0] as { subject: string; to: string }
    expect(email.to).toBe('member@example.com')
    expect(email.subject.toLowerCase()).toContain('passkey')
  })
})

describe('passkey authentication', () => {
  function seedCredential(h: Harness, overrides: Record<string, unknown> = {}) {
    h.store['webauthn-credentials'].push({
      id: 'cred-1',
      counter: 0,
      credentialID: 'credential-1',
      deviceName: 'iPhone',
      publicKey: Buffer.from([1, 2, 3]).toString('base64url'),
      user: 'user-1',
      ...overrides,
    })
  }

  async function loginOptions(h: Harness, handlers = endpoints()) {
    const response = await handlers.authenticateOptions(request(h, { user: null }))
    return challengeCookieId(response)
  }

  it('is usernameless: no email is accepted and no credentials are enumerated', async () => {
    const h = harness()
    const handlers = endpoints()

    const response = await handlers.authenticateOptions(
      request(h, { body: { email: 'member@example.com' }, user: null }),
    )

    expect(response.status).toBe(200)
    const body = (await response.json()) as { options: Record<string, unknown> }
    expect(body.options.allowCredentials).toBeUndefined()
  })

  it('rate limits unauthenticated challenge creation', async () => {
    const options = resolveOptions({
      rateLimit: { passkeyOptionsPerIp: { max: 2, windowSeconds: 60 } },
      serverURL: SERVER_URL,
    })
    const h = harness()
    const handlers = endpoints(options)

    await handlers.authenticateOptions(request(h, { ip: '10.5.5.1', user: null }))
    await handlers.authenticateOptions(request(h, { ip: '10.5.5.1', user: null }))
    const blocked = await handlers.authenticateOptions(request(h, { ip: '10.5.5.1', user: null }))

    expect(blocked.status).toBe(429)
  })

  it('creates a native session on a valid assertion', async () => {
    const h = harness()
    const handlers = endpoints()
    seedCredential(h)

    const challengeId = await loginOptions(h)
    const response = await handlers.authenticateVerify(
      request(h, {
        body: { response: { id: 'credential-1' } },
        headers: challengeHeaders(challengeId),
        user: null,
      }),
    )

    expect(response.status).toBe(200)
    const cookie = response.headers
      .getSetCookie()
      .find((entry) => entry.startsWith('payload-token='))
    expect(cookie).toContain('HttpOnly')

    expect(loginSessions(h)).toHaveLength(1)
    expect(h.store['webauthn-credentials'][0].counter).toBe(1)
  })

  it('rejects a replayed assertion', async () => {
    const h = harness()
    const handlers = endpoints()
    seedCredential(h)

    const challengeId = await loginOptions(h)
    const body = { response: { id: 'credential-1' } }

    const first = await handlers.authenticateVerify(
      request(h, { body, headers: challengeHeaders(challengeId), user: null }),
    )
    const replay = await handlers.authenticateVerify(
      request(h, { body, headers: challengeHeaders(challengeId), user: null }),
    )

    expect(first.status).toBe(200)
    expect(replay.status).toBe(401)
    expect(loginSessions(h)).toHaveLength(1)
  })

  it('rejects a non-increasing signature counter (cloned credential)', async () => {
    const h = harness()
    const handlers = endpoints()
    seedCredential(h, { counter: 7 })

    vi.mocked(verifyAuthenticationResponse).mockResolvedValue({
      authenticationInfo: {
        credentialBackedUp: false,
        credentialDeviceType: 'singleDevice',
        credentialID: 'credential-1',
        newCounter: 7,
        origin: SERVER_URL,
        rpID: 'localhost',
        userVerified: true,
      },
      verified: true,
    } as never)

    const challengeId = await loginOptions(h)
    const response = await handlers.authenticateVerify(
      request(h, {
        body: { response: { id: 'credential-1' } },
        headers: challengeHeaders(challengeId),
        user: null,
      }),
    )

    expect(response.status).toBe(401)
    expect(h.store['webauthn-credentials'][0].counter).toBe(7)
    expect(loginSessions(h)).toHaveLength(0)
  })

  it('rejects an assertion whose userHandle belongs to another account', async () => {
    const h = harness()
    const handlers = endpoints()
    seedCredential(h)

    const challengeId = await loginOptions(h)
    const response = await handlers.authenticateVerify(
      request(h, {
        body: {
          response: {
            id: 'credential-1',
            response: { userHandle: toWebAuthnUserHandle('user-someone-else') },
          },
        },
        headers: challengeHeaders(challengeId),
        user: null,
      }),
    )

    expect(response.status).toBe(401)
    expect(loginSessions(h)).toHaveLength(0)
  })

  it('accepts an assertion whose userHandle matches the credential owner', async () => {
    const h = harness()
    const handlers = endpoints()
    seedCredential(h)

    const challengeId = await loginOptions(h)
    const response = await handlers.authenticateVerify(
      request(h, {
        body: {
          response: {
            id: 'credential-1',
            response: { userHandle: toWebAuthnUserHandle('user-1') },
          },
        },
        headers: challengeHeaders(challengeId),
        user: null,
      }),
    )

    expect(response.status).toBe(200)
  })

  it('rejects a login for a user outside the role allowlist', async () => {
    const options = resolveOptions({
      access: { allowedRoles: ['admin'] },
      serverURL: SERVER_URL,
    })
    const h = harness({ role: 'editor' })
    const handlers = endpoints(options)
    seedCredential(h)

    const challengeId = await loginOptions(h, handlers)
    const response = await handlers.authenticateVerify(
      request(h, {
        body: { response: { id: 'credential-1' } },
        headers: challengeHeaders(challengeId),
        user: null,
      }),
    )

    expect(response.status).toBe(401)
    expect(loginSessions(h)).toHaveLength(0)
  })

  it('returns the same generic error for unknown credentials', async () => {
    const h = harness()
    const handlers = endpoints()

    const challengeId = await loginOptions(h)
    const response = await handlers.authenticateVerify(
      request(h, {
        body: { response: { id: 'does-not-exist' } },
        headers: challengeHeaders(challengeId),
        user: null,
      }),
    )

    expect(response.status).toBe(401)
    expect(await response.json()).toEqual({ error: 'Passkey authentication failed.' })
  })
})

describe('passkey management', () => {
  it('lists only metadata for the current user', async () => {
    const h = harness()
    h.store['webauthn-credentials'].push({
      id: 'cred-1',
      credentialID: 'credential-1',
      deviceName: 'iPhone',
      publicKey: 'SECRET-KEY-MATERIAL',
      user: 'user-1',
    })
    const handlers = endpoints()

    const response = await handlers.credentials(
      request(h, { url: `http://localhost:3006/api/auth/webauthn/credentials` }),
    )

    expect(response.status).toBe(200)
    const body = (await response.json()) as { credentials: Record<string, unknown>[] }
    expect(body.credentials).toHaveLength(1)
    expect(JSON.stringify(body.credentials[0])).not.toContain('SECRET-KEY-MATERIAL')
    expect(JSON.stringify(body.credentials[0])).not.toContain('credential-1')
  })

  it('refuses to delete a credential of another user', async () => {
    const h = harness({ users: [{ id: 'user-victim', email: 'victim@example.com' }] })
    h.store['webauthn-credentials'].push({
      id: 'cred-1',
      credentialID: 'credential-1',
      user: 'user-victim',
    })
    const handlers = endpoints()

    const response = await handlers.deleteCredential(request(h, { routeParams: { id: 'cred-1' } }))

    expect(response.status).toBe(403)
    expect(h.store['webauthn-credentials']).toHaveLength(1)
  })

  describe('webauthn.canManageUser', () => {
    function victimHarness() {
      const h = harness({ users: [{ id: 'user-victim', email: 'victim@example.com' }] })
      h.store['webauthn-credentials'].push({
        id: 'cred-1',
        credentialID: 'credential-1',
        user: 'user-victim',
      })
      return h
    }

    function withCanManage(canManageUser: (...args: never[]) => unknown) {
      return endpoints(
        resolveOptions({
          access: { allowAllExistingUsers: true },
          serverURL: SERVER_URL,
          webauthn: { canManageUser: canManageUser as never },
        }),
      )
    }

    it('awaits an asynchronous callback and honours an explicit `true`', async () => {
      const h = victimHarness()
      const handlers = withCanManage(async () => true)

      const response = await handlers.deleteCredential(
        request(h, { routeParams: { id: 'cred-1' } }),
      )

      expect(response.status).toBe(200)
      expect(h.store['webauthn-credentials']).toHaveLength(0)
    })

    it('does not treat the Promise itself, or any non-`true` value, as a grant', async () => {
      for (const result of [async () => false, async () => 'yes', () => 1, () => 'true']) {
        const h = victimHarness()
        const response = await withCanManage(result).deleteCredential(
          request(h, { routeParams: { id: 'cred-1' } }),
        )

        expect(response.status).toBe(403)
        expect(h.store['webauthn-credentials']).toHaveLength(1)
      }
    })

    it('fails closed when the callback throws or rejects', async () => {
      for (const callback of [
        () => {
          throw new Error('boom')
        },
        async () => {
          throw new Error('boom')
        },
      ]) {
        const h = victimHarness()
        const response = await withCanManage(callback).deleteCredential(
          request(h, { routeParams: { id: 'cred-1' } }),
        )

        expect(response.status).toBe(403)
        expect(h.store['webauthn-credentials']).toHaveLength(1)
      }
    })
  })

  it('deletes an owned credential', async () => {
    const h = harness()
    h.store['webauthn-credentials'].push({
      id: 'cred-1',
      credentialID: 'credential-1',
      user: 'user-1',
    })
    const handlers = endpoints()

    const response = await handlers.deleteCredential(request(h, { routeParams: { id: 'cred-1' } }))

    expect(response.status).toBe(200)
    expect(h.store['webauthn-credentials']).toHaveLength(0)
  })

  it('answers 404 for an unknown credential id on rename and delete', async () => {
    const h = harness()
    const handlers = endpoints()

    const renamed = await handlers.renameCredential(
      request(h, { body: { deviceName: 'Office PC' }, routeParams: { id: 'missing' } }),
    )
    const deleted = await handlers.deleteCredential(
      request(h, { routeParams: { id: 'missing' } }),
    )

    expect(renamed.status).toBe(404)
    expect(deleted.status).toBe(404)
  })

  it('renames an owned credential', async () => {
    const h = harness()
    h.store['webauthn-credentials'].push({
      id: 'cred-1',
      credentialID: 'credential-1',
      deviceName: 'Old',
      user: 'user-1',
    })
    const handlers = endpoints()

    const response = await handlers.renameCredential(
      request(h, { body: { deviceName: 'Office PC' }, routeParams: { id: 'cred-1' } }),
    )

    expect(response.status).toBe(200)
    expect(h.store['webauthn-credentials'][0].deviceName).toBe('Office PC')
  })
})

describe('passkey registration step-up (recent authentication)', () => {
  it('refuses to register when the session is older than the configured window', async () => {
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      serverURL: SERVER_URL,
      webauthn: { registrationMaxSessionAgeSeconds: 600 },
    })
    // 11 minutes old: an attacker with a stolen cookie must re-authenticate.
    const h = harness({ sessionAgeSeconds: 11 * 60 })
    const handlers = endpoints(options)

    const response = await handlers.registerOptions(request(h))

    expect(response.status).toBe(401)
    expect(await response.json()).toEqual(expect.objectContaining({ code: 'reauth_required' }))
    expect(generateRegistrationOptions).not.toHaveBeenCalled()
    expect(h.store['webauthn-challenges']).toHaveLength(0)
  })

  it('re-checks the window on register-verify as well', async () => {
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      serverURL: SERVER_URL,
      webauthn: { registrationMaxSessionAgeSeconds: 600 },
    })
    const h = harness()
    const handlers = endpoints(options)

    const optionsResponse = await handlers.registerOptions(request(h))
    const challengeId = challengeCookieId(optionsResponse)

    // The ceremony took too long / the session aged out in between.
    ;(h.user.sessions as { createdAt: string }[])[0].createdAt = new Date(
      Date.now() - 11 * 60 * 1000,
    ).toISOString()

    const response = await handlers.registerVerify(
      request(h, {
        body: { response: { id: 'credential-1' } },
        headers: challengeHeaders(challengeId),
      }),
    )

    expect(response.status).toBe(401)
    expect(h.store['webauthn-credentials']).toHaveLength(0)
  })

  it('accepts a session inside the window and can be switched off explicitly', async () => {
    const h = harness({ sessionAgeSeconds: 5 * 60 })
    const handlers = endpoints(
      resolveOptions({
        access: { allowAllExistingUsers: true },
        serverURL: SERVER_URL,
        webauthn: { registrationMaxSessionAgeSeconds: 600 },
      }),
    )

    expect((await handlers.registerOptions(request(h))).status).toBe(200)

    const disabled = endpoints(
      resolveOptions({
        access: { allowAllExistingUsers: true },
        serverURL: SERVER_URL,
        webauthn: { registrationMaxSessionAgeSeconds: 0 },
      }),
    )
    const stale = harness({ sessionAgeSeconds: 24 * 60 * 60 })

    expect((await disabled.registerOptions(request(stale))).status).toBe(200)
  })

  it('treats a missing session id as not fresh (fail closed)', async () => {
    const h = harness()
    delete (h.user as { _sid?: string })._sid
    const handlers = endpoints()

    const response = await handlers.registerOptions(request(h))

    expect(response.status).toBe(401)
    expect(await response.json()).toEqual(expect.objectContaining({ code: 'reauth_required' }))
  })
})

describe('passkey login access rules', () => {
  function seedCredential(h: Harness) {
    h.store['webauthn-credentials'].push({
      id: 'cred-1',
      counter: 0,
      credentialID: 'credential-1',
      publicKey: Buffer.from([1, 2, 3]).toString('base64url'),
      user: 'user-1',
    })
  }

  it('enforces an async access.isAllowed on passkey login', async () => {
    const isAllowed = vi.fn().mockResolvedValue(false)
    const options = resolveOptions({
      access: { isAllowed },
      serverURL: SERVER_URL,
    })
    const h = harness()
    const handlers = endpoints(options)
    seedCredential(h)

    const optionsResponse = await handlers.authenticateOptions(request(h, { user: null }))
    const challengeId = challengeCookieId(optionsResponse)

    const response = await handlers.authenticateVerify(
      request(h, {
        body: { response: { id: 'credential-1' } },
        headers: challengeHeaders(challengeId),
        user: null,
      }),
    )

    expect(response.status).toBe(401)
    expect(isAllowed).toHaveBeenCalledWith(
      expect.objectContaining({ email: 'member@example.com', method: 'passkey-login' }),
    )
    expect(loginSessions(h)).toHaveLength(0)
  })

  it('allows a passkey login for a user with a relationship role', async () => {
    const options = resolveOptions({
      access: { allowedRoles: ['admin'], roleFields: ['roles'] },
      serverURL: SERVER_URL,
    })
    const h = harness()
    h.store.users[0].roles = [{ id: 'role-1', name: 'Administrator', slug: 'admin' }]
    // The credential's populated `user` field only reaches one level deep, so
    // its `roles` are raw ids — the plugin must re-read the account before
    // applying the rules (otherwise a valid role would look like an unknown id).
    h.store['webauthn-credentials'].push({
      id: 'cred-1',
      counter: 0,
      credentialID: 'credential-1',
      publicKey: Buffer.from([1, 2, 3]).toString('base64url'),
      user: { id: 'user-1', email: 'member@example.com', roles: ['role-1'] },
    })
    const handlers = endpoints(options)

    const optionsResponse = await handlers.authenticateOptions(request(h, { user: null }))
    const challengeId = challengeCookieId(optionsResponse)

    const response = await handlers.authenticateVerify(
      request(h, {
        body: { response: { id: 'credential-1' } },
        headers: challengeHeaders(challengeId),
        user: null,
      }),
    )

    expect(response.status).toBe(200)
  })

  it('requires the recent-authentication window only for registration, not login', async () => {
    const options = resolveOptions({
      access: { allowAllExistingUsers: true },
      serverURL: SERVER_URL,
      webauthn: { registrationMaxSessionAgeSeconds: 1 },
    })
    const h = harness({ sessionAgeSeconds: 3600 })
    const handlers = endpoints(options)
    seedCredential(h)

    const optionsResponse = await handlers.authenticateOptions(request(h, { user: null }))
    const challengeId = challengeCookieId(optionsResponse)

    const response = await handlers.authenticateVerify(
      request(h, {
        body: { response: { id: 'credential-1' } },
        headers: challengeHeaders(challengeId),
        user: null,
      }),
    )

    expect(response.status).toBe(200)
  })
})
