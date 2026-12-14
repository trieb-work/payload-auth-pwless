import type { Payload, PayloadRequest } from 'payload'

import { getPayload, handleEndpoints } from 'payload'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { findLastEmailTo, resetSentEmails } from '../../dev/helpers/testEmailAdapter'
import config from '../../dev/payload.config'
import { createAgentLoginEndpoint } from '../../src/endpoints/agent-login'
import { createMagicLinkEndpoints } from '../../src/endpoints/magic-link'
import { createRefreshEndpoints } from '../../src/endpoints/refresh'
import { resolveOptions } from '../../src/types'
import { generateUnusablePassword } from '../../src/utilities/passwords'
import { hashToken } from '../../src/utilities/tokens'

let payload: Payload

const options = resolveOptions({
  access: { allowedRoles: ['admin', 'editor'] },
  // Keep the suite fast; the default floor is covered by unit tests.
  magicLink: { minResponseMs: 0 },
  serverURL: 'http://localhost:3000',
})

const usersSlug = 'users'

beforeAll(async () => {
  payload = await getPayload({ config })
  await payload.delete({
    collection: 'magic-link-tokens',
    overrideAccess: true,
    where: {},
  })
})

afterAll(async () => {
  await payload.destroy?.()
})

function makeRequest(body: unknown, extra: Partial<PayloadRequest> = {}): PayloadRequest {
  return {
    headers: new Headers({ host: 'localhost:3000', 'x-forwarded-for': '10.42.0.1' }),
    json: async () => body,
    payload,
    url: 'http://localhost:3000/api/auth/test',
    ...extra,
  } as unknown as PayloadRequest
}

/**
 * Request from a specific client IP. The int suite shares one MongoDB, so
 * per-IP rate limit buckets are shared as well — tests that need a fresh
 * budget pick their own address.
 */
function makeRequestFrom(body: unknown, ip: string): PayloadRequest {
  return makeRequest(body, {
    headers: new Headers({ host: 'localhost:3000', 'x-forwarded-for': ip }),
  })
}

function magicLinkHandler(path: string) {
  const endpoint = createMagicLinkEndpoints(options).find((entry) => entry.path === path)
  if (!endpoint) {
    throw new Error(`endpoint ${path} not found`)
  }
  return endpoint.handler
}

async function createUser(email: string, role: string): Promise<string> {
  const created = await payload.create({
    collection: usersSlug,
    data: { email, password: generateUnusablePassword(), role: role as 'admin' },
    overrideAccess: true,
  })
  return String(created.id)
}

function readTokenFromEmail(html: string | undefined): string {
  const match = html?.match(/href="([^"]+)"/)
  if (!match) {
    throw new Error('no link found in email html')
  }
  return new URL(match[1]).searchParams.get('token')!
}

describe('plugin registered collections and fields', () => {
  it('adds the internal collections', () => {
    const slugs = payload.config.collections.map((collection) => collection.slug)

    expect(slugs).toEqual(
      expect.arrayContaining([
        'webauthn-credentials',
        'webauthn-challenges',
        'magic-link-tokens',
        'auth-rate-limits',
      ]),
    )
  })

  it('uses Payload native sessions on the users collection', () => {
    const users = payload.config.collections.find((collection) => collection.slug === usersSlug)!
    const auth = users.auth as unknown as Record<string, unknown>

    expect(auth.useSessions).toBe(true)
    expect(auth.tokenExpiration).toBe(7200)
    expect(auth.disableLocalStrategy).toBeUndefined()
    // Payload's own strategy list stays untouched, which is what makes the
    // plugin's tokens verifiable by Payload's own auth strategies.
    expect(auth.strategies ?? []).toEqual([])
  })

  it('extends the users collection with the plugin fields', () => {
    const users = payload.config.collections.find((collection) => collection.slug === usersSlug)!
    const fieldNames = users.fields.map((field) => ('name' in field ? field.name : undefined))

    expect(fieldNames, `fields: ${JSON.stringify(fieldNames)}`).toEqual(
      expect.arrayContaining([
        'applicationContext',
        'lastLoginAt',
        'passkeyManagement',
        'sessions',
      ]),
    )

    // The `socialAccounts` field only exists when OAuth is enabled, which is
    // off by default.
    expect(fieldNames).not.toContain('socialAccounts')
    // Payload injects the email field itself; the plugin must not add a second.
    expect(fieldNames.filter((name) => name === 'email')).toHaveLength(1)
  })

  it('creates MongoDB TTL indexes for the short-lived collections', async () => {
    const db = (
      payload.db as unknown as {
        connection: {
          db: {
            collection: (name: string) => {
              indexes: () => Promise<
                { expireAfterSeconds?: number; key: Record<string, unknown>; name: string }[]
              >
            }
          }
        }
      }
    ).connection.db

    for (const collection of ['webauthn-challenges', 'magic-link-tokens', 'auth-rate-limits']) {
      const indexes = await db.collection(collection).indexes()
      const ttl = indexes.find((index) => index.expireAfterSeconds === 0)

      expect(ttl, `${collection} indexes: ${JSON.stringify(indexes)}`).toBeDefined()
      expect(Object.keys(ttl!.key)).toEqual(['expiresAt'])
    }
  })
})

describe('internal collections are closed to the REST API', () => {
  it('refuses to create a webauthn credential through the generic API', async () => {
    await expect(
      payload.create({
        collection: 'webauthn-credentials',
        data: {
          credentialID: 'attacker-credential',
          publicKey: 'attacker-key',
          user: '000000000000000000000000',
        },
        overrideAccess: false,
      }),
    ).rejects.toThrow()
  })

  it('refuses to read webauthn credentials or magic link tokens', async () => {
    await expect(
      payload.find({ collection: 'webauthn-credentials', overrideAccess: false }),
    ).rejects.toThrow()

    await expect(
      payload.find({ collection: 'magic-link-tokens', overrideAccess: false }),
    ).rejects.toThrow()
  })
})

describe('magic link login against a real Payload + MongoDB', () => {
  it('logs an allowed user in with a Payload-native session', async () => {
    resetSentEmails()
    const email = 'int-admin@example.com'
    const userId = await createUser(email, 'admin')

    const request = magicLinkHandler('/auth/magic-link/request')
    const response = await request(makeRequest({ email }))

    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({ message: expect.any(String), success: true })

    const email1 = findLastEmailTo(email)
    expect(email1).toBeDefined()
    expect(email1!.subject).toContain('login link')

    const token = readTokenFromEmail(email1!.html)

    // Hashed at rest: the raw token is nowhere in the database.
    const stored = await payload.find({
      collection: 'magic-link-tokens',
      overrideAccess: true,
      where: { email: { equals: email } },
    })
    expect(stored.docs).toHaveLength(1)
    expect(stored.docs[0].tokenHash).toBe(hashToken(token))
    expect(JSON.stringify(stored.docs)).not.toContain(token)

    const verify = magicLinkHandler('/auth/magic-link/verify')
    const verifyResponse = await verify(makeRequest({ token }))
    expect(verifyResponse.status).toBe(200)

    const setCookie = verifyResponse.headers.getSetCookie()
    const sessionCookie = setCookie.find((cookie) => cookie.startsWith('payload-token='))!
    const accessToken = /payload-token=([^;]+)/.exec(sessionCookie)![1]

    // 1. Payload's OWN JWT strategy accepts the token — the v0.2.0 secret
    //    mismatch is gone.
    const authResult = await payload.auth({
      headers: new Headers({ cookie: `payload-token=${accessToken}` }),
    })
    expect(authResult.user?.id).toBe(userId)

    // 2. The session id is persisted in the user's sessions array.
    const storedUser = (await payload.db.findOne({
      collection: usersSlug,
      where: { id: { equals: userId } },
    })) as unknown as { sessions?: { id: string }[] }

    expect(storedUser.sessions).toHaveLength(1)

    const claims = JSON.parse(
      Buffer.from(accessToken.split('.')[1], 'base64url').toString('utf8'),
    ) as { exp: number; sid: string }

    expect(claims.sid).toBe(storedUser.sessions![0].id)

    // 3. A second click on the same link is refused (single use).
    const replay = await verify(makeRequest({ token }))
    expect(replay.status).toBe(401)

    // 4. Payload's own refresh endpoint accepts and refreshes the session.
    const refreshResponse = await handleEndpoints({
      config: payload.config,
      request: new Request('http://localhost:3000/api/users/refresh-token', {
        headers: { cookie: `payload-token=${accessToken}`, host: 'localhost:3000' },
        method: 'POST',
      }),
    })

    expect(refreshResponse.status).toBe(200)

    const refreshedCookie = refreshResponse.headers
      .getSetCookie()
      .find((cookie) => cookie.startsWith('payload-token='))!
    const refreshedToken = /payload-token=([^;]+)/.exec(refreshedCookie)![1]

    const refreshedClaims = JSON.parse(
      Buffer.from(refreshedToken.split('.')[1], 'base64url').toString('utf8'),
    ) as { exp: number; sid: string }

    expect(refreshedClaims.sid).toBe(claims.sid)
    expect(refreshedClaims.exp).toBeGreaterThan(claims.exp - 1)

    // 5. Payload's own logout endpoint revokes the session.
    const logoutResponse = await handleEndpoints({
      config: payload.config,
      request: new Request('http://localhost:3000/api/users/logout', {
        headers: { cookie: `payload-token=${refreshedToken}`, host: 'localhost:3000' },
        method: 'POST',
      }),
    })

    expect(logoutResponse.status).toBe(200)

    const afterLogout = (await payload.db.findOne({
      collection: usersSlug,
      where: { id: { equals: userId } },
    })) as unknown as { sessions?: { id: string }[] }

    expect(afterLogout.sessions ?? []).toHaveLength(0)

    // And the revoked token is rejected, exactly like a native logout.
    await expect(
      payload.auth({ headers: new Headers({ cookie: `payload-token=${refreshedToken}` }) }),
    ).resolves.toMatchObject({ user: null })
  })

  it('returns the same response for unknown and disallowed addresses', async () => {
    resetSentEmails()
    await createUser('int-viewer@example.com', 'viewer')

    const request = magicLinkHandler('/auth/magic-link/request')
    const allowed = await request(makeRequest({ email: 'int-admin@example.com' }))
    const unknown = await request(makeRequest({ email: 'ghost@example.com' }))
    const disallowed = await request(makeRequest({ email: 'int-viewer@example.com' }))

    const [allowedBody, unknownBody, disallowedBody] = await Promise.all([
      allowed.json(),
      unknown.json(),
      disallowed.json(),
    ])

    expect(unknownBody).toEqual(allowedBody)
    expect(disallowedBody).toEqual(allowedBody)
    expect(allowed.status).toBe(200)

    // Mail went out for the allowed user only.
    expect(findLastEmailTo('ghost@example.com')).toBeUndefined()
    expect(findLastEmailTo('int-viewer@example.com')).toBeUndefined()
    expect(findLastEmailTo('int-admin@example.com')).toBeDefined()
  })

  it('rate limits magic link sends in the database', async () => {
    resetSentEmails()
    const email = 'int-limited@example.com'
    await createUser(email, 'admin')

    const limitedOptions = resolveOptions({
      access: { allowedRoles: ['admin'] },
      magicLink: { minResponseMs: 0 },
      rateLimit: { magicLinkRequestPerEmail: { max: 1, windowSeconds: 900 } },
      serverURL: 'http://localhost:3000',
    })

    const handler = createMagicLinkEndpoints(limitedOptions).find(
      (entry) => entry.path === '/auth/magic-link/request',
    )!.handler

    const first = await handler(makeRequest({ email }))
    const second = await handler(makeRequest({ email }))

    // The per-address budget answers generically (a 429 would tell an attacker
    // whether the address exists) but does not send a second mail.
    expect(first.status).toBe(200)
    expect(second.status).toBe(200)
    expect(await second.json()).toEqual(await first.json())
    expect(findLastEmailTo(email)).toBeDefined()

    for (const address of [email]) {
      const sent = await payload.find({
        collection: 'magic-link-tokens',
        overrideAccess: true,
        where: { email: { equals: address } },
      })
      expect(sent.docs).toHaveLength(1)
    }

    const counters = await payload.find({
      collection: 'auth-rate-limits',
      overrideAccess: true,
    })

    expect(counters.docs.length).toBeGreaterThan(0)
    // Only hashed buckets are stored — no plaintext addresses.
    expect(JSON.stringify(counters.docs)).not.toContain(email)
  })

  it('rate limits per client IP with a 429', async () => {
    resetSentEmails()
    const email = 'int-ip-limited@example.com'
    await createUser(email, 'admin')

    const limitedOptions = resolveOptions({
      access: { allowedRoles: ['admin'] },
      magicLink: { minResponseMs: 0 },
      rateLimit: { magicLinkRequestPerIp: { max: 1, windowSeconds: 900 } },
      serverURL: 'http://localhost:3000',
    })

    const handler = createMagicLinkEndpoints(limitedOptions).find(
      (entry) => entry.path === '/auth/magic-link/request',
    )!.handler

    const first = await handler(makeRequestFrom({ email }, '10.77.0.1'))
    const second = await handler(makeRequestFrom({ email }, '10.77.0.1'))

    expect(first.status).toBe(200)
    expect(second.status).toBe(429)
  })

  it('does not create accounts for unknown addresses', async () => {
    const handler = magicLinkHandler('/auth/magic-link/request')
    const before = await payload.count({ collection: usersSlug })

    await handler(makeRequest({ email: 'brand-new-person@example.com' }))

    const after = await payload.count({ collection: usersSlug })
    expect(after.totalDocs).toBe(before.totalDocs)
  })
})

describe('access rules against a real Payload + MongoDB', () => {
  function handlerFor(path: string, pluginOptions: ReturnType<typeof resolveOptions>) {
    const endpoint = createMagicLinkEndpoints(pluginOptions).find((entry) => entry.path === path)
    if (!endpoint) {
      throw new Error(`endpoint ${path} not found`)
    }
    return endpoint.handler
  }

  const openOptions = resolveOptions({
    access: { allowAllExistingUsers: true },
    magicLink: { minResponseMs: 0 },
    serverURL: 'http://localhost:3000',
  })

  it('logs in a user whose role lives in a relationship (Sparrer style)', async () => {
    resetSentEmails()

    const role = await payload.create({
      collection: 'roles',
      data: { name: 'Administrator', slug: 'int-admin-role' },
      overrideAccess: true,
    })

    const email = 'int-rel-role@example.com'
    await payload.create({
      collection: usersSlug,
      data: {
        email,
        password: generateUnusablePassword(),
        // The `role` select stays 'editor' so the plugin's own (dev) config,
        // which uses `role`, keeps working — this user is admitted by the
        // relationship role below.
        role: 'editor',
        roles: [role.id],
      },
      overrideAccess: true,
    })

    const relationshipOptions = resolveOptions({
      access: { allowedRoles: ['int-admin-role'], roleFields: ['roles'] },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3000',
    })

    const request = handlerFor('/auth/magic-link/request', relationshipOptions)
    const response = await request(makeRequestFrom({ email }, '10.77.1.4'))

    expect(response.status).toBe(200)
    const sent = findLastEmailTo(email)
    expect(sent).toBeDefined()

    const verify = handlerFor('/auth/magic-link/verify', relationshipOptions)
    const verifyResponse = await verify(
      makeRequestFrom({ token: readTokenFromEmail(sent!.html) }, '10.77.1.5'),
    )

    // The relationship role made it through both the request and the verify
    // path (the previous implementation locked every relationship-role account
    // out, because it only understood plain string roles).
    expect(verifyResponse.status).toBe(200)

    const storedUser = (await payload.db.findOne({
      collection: usersSlug,
      where: { email: { equals: email } },
    })) as unknown as { sessions?: unknown[] }

    expect(storedUser.sessions).toHaveLength(1)
  })

  it('denies every login while no access rule is configured (secure default)', async () => {
    resetSentEmails()

    const email = 'int-no-rule@example.com'
    await createUser(email, 'admin')

    const noRule = resolveOptions({
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3000',
    })

    const response = await handlerFor(
      '/auth/magic-link/request',
      noRule,
    )(makeRequestFrom({ email }, '10.77.0.2'))

    expect(response.status).toBe(200)
    expect(findLastEmailTo(email)).toBeUndefined()
  })

  it('grants access when allowAllExistingUsers is set explicitly', async () => {
    resetSentEmails()

    const email = 'int-open@example.com'
    await createUser(email, 'admin')

    const response = await handlerFor(
      '/auth/magic-link/request',
      openOptions,
    )(makeRequestFrom({ email }, '10.77.0.3'))

    expect(response.status).toBe(200)
    expect(findLastEmailTo(email)).toBeDefined()
  })

  it('enforces an async access.isAllowed on the real stack', async () => {
    resetSentEmails()

    const email = 'int-isallowed@example.com'
    const userId = await createUser(email, 'admin')
    await payload.update({
      id: userId,
      collection: usersSlug,
      data: { onboardingComplete: true },
      overrideAccess: true,
    })

    const isAllowed = async ({ user }: { user: null | Record<string, unknown> }) =>
      user?.onboardingComplete === true

    const ruleOptions = resolveOptions({
      access: { isAllowed: isAllowed as never },
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3000',
    })

    const allowed = await handlerFor(
      '/auth/magic-link/request',
      ruleOptions,
    )(makeRequestFrom({ email }, '10.77.0.4'))
    expect(allowed.status).toBe(200)
    expect(findLastEmailTo(email)).toBeDefined()

    resetSentEmails()
    await payload.update({
      id: userId,
      collection: usersSlug,
      data: { onboardingComplete: false },
      overrideAccess: true,
    })

    const denied = await handlerFor(
      '/auth/magic-link/request',
      ruleOptions,
    )(makeRequestFrom({ email }, '10.77.0.5'))
    expect(denied.status).toBe(200)
    expect(findLastEmailTo(email)).toBeUndefined()
  })

  it('rejects a magic link whose account email changed after it was issued', async () => {
    resetSentEmails()

    const email = 'int-email-change@example.com'
    const userId = await createUser(email, 'admin')

    const request = handlerFor('/auth/magic-link/request', openOptions)
    await request(makeRequestFrom({ email }, '10.77.0.6'))

    const token = readTokenFromEmail(findLastEmailTo(email)!.html)

    await payload.update({
      id: userId,
      collection: usersSlug,
      data: { email: 'int-email-changed@example.com' },
      overrideAccess: true,
    })

    const verify = handlerFor('/auth/magic-link/verify', openOptions)
    const response = await verify(makeRequestFrom({ token }, '10.77.0.7'))

    expect(response.status).toBe(401)
  })

  it('keeps the last link valid when the send budget is exhausted (anti-DoS)', async () => {
    resetSentEmails()

    const email = 'int-dos@example.com'
    await createUser(email, 'admin')

    const limited = resolveOptions({
      access: { allowedRoles: ['admin'] },
      magicLink: { minResponseMs: 0 },
      rateLimit: { magicLinkRequestPerEmail: { max: 1, windowSeconds: 900 } },
      serverURL: 'http://localhost:3000',
    })

    const request = handlerFor('/auth/magic-link/request', limited)
    await request(makeRequestFrom({ email }, '10.77.0.8'))
    const token = readTokenFromEmail(findLastEmailTo(email)!.html)

    // Second request: no new mail, but the first link must still work.
    const blocked = await request(makeRequestFrom({ email }, '10.77.0.9'))
    expect(blocked.status).toBe(200)
    expect(findLastEmailTo(email)).toBeDefined()

    const verify = handlerFor('/auth/magic-link/verify', limited)
    const response = await verify(makeRequestFrom({ token }, '10.77.1.1'))

    expect(response.status).toBe(200)
  })

  it('re-checks the access rules on token refresh and revokes lost sessions', async () => {
    resetSentEmails()

    const email = 'int-refresh@example.com'
    const userId = await createUser(email, 'admin')

    const createHandler = createRefreshEndpoints(options).find(
      (entry) => entry.path === '/auth/refresh',
    )!.handler

    // Build a session through the magic link flow so the stored `sid` is real.
    const request = handlerFor('/auth/magic-link/request', options)
    await request(makeRequestFrom({ email }, '10.77.1.2'))
    const verify = handlerFor('/auth/magic-link/verify', options)
    const verifyResponse = await verify(
      makeRequestFrom({ token: readTokenFromEmail(findLastEmailTo(email)!.html) }, '10.77.1.3'),
    )
    expect(verifyResponse.status).toBe(200)

    const stored = (await payload.db.findOne({
      collection: usersSlug,
      where: { id: { equals: userId } },
    })) as unknown as { sessions?: { id: string }[] }
    const sid = stored.sessions![0].id

    const refreshRequest = (reqUser: Record<string, unknown>) =>
      ({
        headers: new Headers({ host: 'localhost:3000', 'x-forwarded-for': '10.42.0.9' }),
        payload,
        url: 'http://localhost:3000/api/auth/refresh',
        user: reqUser,
      }) as unknown as PayloadRequest

    const refreshUser = { id: userId, _sid: sid, collection: usersSlug, email }

    const allowed = await createHandler(refreshRequest(refreshUser))
    expect(allowed.status).toBe(200)

    // Role removed in the meantime → refresh refuses and revokes.
    await payload.update({
      id: userId,
      collection: usersSlug,
      data: { role: 'viewer' },
      overrideAccess: true,
    })

    const denied = await createHandler(refreshRequest(refreshUser))
    expect(denied.status).toBe(401)

    const afterDenial = (await payload.db.findOne({
      collection: usersSlug,
      where: { id: { equals: userId } },
    })) as unknown as { sessions?: unknown[] }

    expect(afterDenial.sessions ?? []).toHaveLength(0)
  })
})

describe('dev-only agent login', () => {
  it('issues a session for the auto-created agent account that passes the access rule', async () => {
    const agentOptions = resolveOptions({
      access: { allowedRoles: ['admin', 'editor'] },
      agentLogin: { secret: 'int-agent-secret', userData: { role: 'admin' } },
      enableAgentLogin: true,
      magicLink: { minResponseMs: 0 },
      serverURL: 'http://localhost:3000',
    })

    const endpoint = createAgentLoginEndpoint(agentOptions)
    const response = await endpoint.handler({
      headers: new Headers({ host: 'localhost:3000' }),
      payload,
      url: 'http://localhost:3000/api/auth/agent-login?secret=int-agent-secret',
    } as unknown as PayloadRequest)

    expect(response.status).toBe(302)
    expect(
      response.headers.getSetCookie().some((cookie) => cookie.startsWith('payload-token=')),
    ).toBe(true)
  })
})
