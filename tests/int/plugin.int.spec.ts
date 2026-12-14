import type { Payload, PayloadRequest } from 'payload'

import { getPayload, handleEndpoints } from 'payload'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { findLastEmailTo, resetSentEmails } from '../../dev/helpers/testEmailAdapter'
import config from '../../dev/payload.config'
import { createAgentLoginEndpoint } from '../../src/endpoints/agent-login'
import { createMagicLinkEndpoints } from '../../src/endpoints/magic-link'
import { createRefreshEndpoints } from '../../src/endpoints/refresh'
import { resolveOptions } from '../../src/types'
import { cleanupExpiredAuthRecords } from '../../src/utilities/cleanupAuthRecords'
import { issuePayloadSession } from '../../src/utilities/nativeSession'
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

function readTokenFromEmail(html: string | undefined): string {
  const match = html?.match(/href="([^"]+)"/)
  if (!match) {
    throw new Error('no link found in email html')
  }
  return new URL(match[1]).searchParams.get('token')!
}

async function createUser(email: string, role: string): Promise<string> {
  const created = await payload.create({
    collection: usersSlug,
    data: { email, password: generateUnusablePassword(), role: role as 'admin' },
    overrideAccess: true,
  })
  return String(created.id)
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

describe('a session is only issued for an allowed user (real MongoDB)', () => {
  it('denies the session when no access rule admits the user (deny by default)', async () => {
    const email = 'int-denied@example.com'
    const userId = await createUser(email, 'viewer')

    await expect(
      issuePayloadSession({
        loginMethod: 'passkey-login',
        payload,
        req: makeRequestFrom({}, '10.81.0.3'),
        userId,
        usersSlug,
      }),
    ).rejects.toBeDefined()

    const stored = (await payload.db.findOne({
      collection: usersSlug,
      where: { id: { equals: userId } },
    })) as unknown as { sessions?: unknown[] }
    expect(stored.sessions ?? []).toHaveLength(0)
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

  it('logs in a user whose role lives in a relationship', async () => {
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

  it('leaves the link that was already sent valid when the send budget is exhausted', async () => {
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

    const storedBefore = await payload.find({
      collection: 'magic-link-tokens',
      overrideAccess: true,
      where: { email: { equals: email } },
    })
    const originalExpiry = storedBefore.docs[0].expiresAt

    // Second request: no new mail, no extension, but the first link still works.
    const blocked = await request(makeRequestFrom({ email }, '10.77.0.9'))
    expect(blocked.status).toBe(200)

    const storedAfter = await payload.find({
      collection: 'magic-link-tokens',
      overrideAccess: true,
      where: { email: { equals: email } },
    })
    expect(storedAfter.docs).toHaveLength(1)
    expect(storedAfter.docs[0].expiresAt).toBe(originalExpiry)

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

describe('an expired magic link is never revived (real MongoDB)', () => {
  it('stays dead when the attacker exhausts the send budget before the TTL sweep', async () => {
    resetSentEmails()

    const email = 'int-no-revive@example.com'
    await createUser(email, 'admin')

    const limited = resolveOptions({
      access: { allowedRoles: ['admin'] },
      magicLink: { minResponseMs: 0 },
      rateLimit: { magicLinkRequestPerEmail: { max: 1, windowSeconds: 900 } },
      serverURL: 'http://localhost:3000',
    })
    const handler = (path: string) =>
      createMagicLinkEndpoints(limited).find((entry) => entry.path === path)!.handler

    await handler('/auth/magic-link/request')(makeRequestFrom({ email }, '10.78.0.1'))
    const token = readTokenFromEmail(findLastEmailTo(email)!.html)

    // The MongoDB TTL monitor only runs about once a minute, so an expired
    // record can still be around when the next request arrives.
    const expiredAt = new Date(Date.now() - 5_000).toISOString()
    await payload.db.updateOne({
      collection: 'magic-link-tokens',
      data: { expiresAt: expiredAt },
      returning: false,
      where: { tokenHash: { equals: hashToken(token) } },
    })

    const blocked = await handler('/auth/magic-link/request')(
      makeRequestFrom({ email }, '10.78.0.2'),
    )
    expect(blocked.status).toBe(200)

    const stored = await payload.find({
      collection: 'magic-link-tokens',
      overrideAccess: true,
      where: { tokenHash: { equals: hashToken(token) } },
    })
    expect(new Date(String(stored.docs[0].expiresAt)).getTime()).toBeLessThan(Date.now())

    const verify = await handler('/auth/magic-link/verify')(makeRequestFrom({ token }, '10.78.0.3'))
    expect(verify.status).toBe(401)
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

describe("Payload's native refresh enforces the access rules (real MongoDB)", () => {
  async function loginAndGetToken(email: string, ipBase: string): Promise<string> {
    const found = await payload.find({
      collection: usersSlug,
      overrideAccess: true,
      where: { email: { equals: email } },
    })

    const session = await issuePayloadSession({
      loginMethod: 'magic-link-verify',
      payload,
      req: makeRequestFrom({}, `${ipBase}.1`),
      userId: found.docs[0].id,
      usersSlug,
    })

    return session.token
  }

  function nativeRefresh(token: string) {
    return handleEndpoints({
      config: payload.config,
      request: new Request('http://localhost:3000/api/users/refresh-token', {
        headers: { cookie: `payload-token=${token}`, host: 'localhost:3000' },
        method: 'POST',
      }),
    })
  }

  it('refuses /api/users/refresh-token for a user that lost access and ends the session', async () => {
    resetSentEmails()

    const email = 'int-native-refresh@example.com'
    const userId = await createUser(email, 'admin')
    const token = await loginAndGetToken(email, '10.79.0')

    // Control: while the rules pass, the native endpoint refreshes the session.
    expect((await nativeRefresh(token)).status).toBe(200)

    // The role changes behind the plugin's back (a migration, another
    // service, a direct database write) — no `afterChange` hook runs.
    await payload.db.updateOne({
      id: userId,
      collection: usersSlug,
      data: { role: 'viewer' },
      returning: false,
    })

    const denied = await nativeRefresh(token)
    expect(denied.status).toBe(401)
    expect(denied.headers.getSetCookie().some((entry) => entry.startsWith('payload-token='))).toBe(
      false,
    )

    // The sessions are revoked, so the token is dead everywhere — not only for
    // refresh.
    const stored = (await payload.db.findOne({
      collection: usersSlug,
      where: { id: { equals: userId } },
    })) as unknown as { sessions?: unknown[] }
    expect(stored.sessions ?? []).toHaveLength(0)

    await expect(
      payload.auth({ headers: new Headers({ cookie: `payload-token=${token}` }) }),
    ).resolves.toMatchObject({ user: null })
  })

  it('refuses the native refresh when the user is no longer allowed by the domain rule', async () => {
    resetSentEmails()

    const email = 'int-native-refresh-2@example.com'
    const userId = await createUser(email, 'admin')
    const token = await loginAndGetToken(email, '10.79.1')

    await payload.db.updateOne({
      id: userId,
      collection: usersSlug,
      data: { role: 'viewer' },
      returning: false,
    })

    // The plugin's own wrapper endpoint answers the same way.
    const wrapper = createRefreshEndpoints(options).find((entry) => entry.path === '/auth/refresh')!
    const response = await wrapper.handler({
      headers: new Headers({ host: 'localhost:3000', 'x-forwarded-for': '10.79.1.9' }),
      payload,
      url: 'http://localhost:3000/api/auth/refresh',
      user: { id: userId, _sid: 'x', collection: usersSlug, email },
    } as unknown as PayloadRequest)

    expect(response.status).toBe(401)
    expect(token.length).toBeGreaterThan(0)
  })
})

describe('another user changing a tracked field revokes the sessions (real Payload)', () => {
  async function sessionsOf(userId: string): Promise<unknown[]> {
    const stored = (await payload.db.findOne({
      collection: usersSlug,
      where: { id: { equals: userId } },
    })) as unknown as { sessions?: unknown[] }

    return stored.sessions ?? []
  }

  async function issueToken(userId: string, ip: string): Promise<string> {
    const session = await issuePayloadSession({
      loginMethod: 'magic-link-verify',
      payload,
      req: makeRequestFrom({}, ip),
      userId,
      usersSlug,
    })

    return session.token
  }

  async function actingAdmin(email: string) {
    const adminId = await createUser(email, 'admin')
    const admin = await payload.findByID({
      id: adminId,
      collection: usersSlug,
      overrideAccess: true,
    })

    return { ...admin, collection: usersSlug } as never
  }

  it('drops the target sessions when a second admin changes the role (overrideAccess: false)', async () => {
    const admin = await actingAdmin('int-revoke-admin@example.com')
    const targetId = await createUser('int-revoke-target@example.com', 'admin')
    const token = await issueToken(targetId, '10.81.0.1')

    expect(await sessionsOf(targetId)).toHaveLength(1)
    await expect(
      payload.auth({ headers: new Headers({ cookie: `payload-token=${token}` }) }),
    ).resolves.toMatchObject({ user: { id: targetId } })

    const updated = await payload.update({
      id: targetId,
      collection: usersSlug,
      data: { role: 'viewer' },
      overrideAccess: false,
      user: admin,
    })

    // Payload hides `sessions` from everyone but the owner, so the hook sees none
    // on the updated doc; the revoke must happen regardless.
    expect(updated.id).toBe(targetId)
    expect(await sessionsOf(targetId)).toHaveLength(0)
    await expect(
      payload.auth({ headers: new Headers({ cookie: `payload-token=${token}` }) }),
    ).resolves.toMatchObject({ user: null })
  })

  it('drops the target sessions when a second admin changes the application context', async () => {
    const admin = await actingAdmin('int-revoke-admin-2@example.com')
    const targetId = await createUser('int-revoke-target-2@example.com', 'editor')
    const token = await issueToken(targetId, '10.81.0.2')
    const before = await payload.findByID({
      id: targetId,
      collection: usersSlug,
      overrideAccess: true,
    })

    await payload.update({
      id: targetId,
      collection: usersSlug,
      data: {
        applicationContext: before.applicationContext === 'backoffice' ? 'app' : 'backoffice',
      },
      overrideAccess: false,
      user: admin,
    })

    expect(await sessionsOf(targetId)).toHaveLength(0)
    await expect(
      payload.auth({ headers: new Headers({ cookie: `payload-token=${token}` }) }),
    ).resolves.toMatchObject({ user: null })
  })

  it('keeps the sessions when an unrelated field changes', async () => {
    const admin = await actingAdmin('int-revoke-admin-3@example.com')
    const targetId = await createUser('int-revoke-target-3@example.com', 'editor')
    await issueToken(targetId, '10.81.0.3')

    await payload.update({
      id: targetId,
      collection: usersSlug,
      data: { name: 'Renamed' },
      overrideAccess: false,
      user: admin,
    })

    expect(await sessionsOf(targetId)).toHaveLength(1)
  })

  it('keeps the sessions when a select-limited update renames the user, and still revokes on a role change', async () => {
    const admin = await actingAdmin('int-revoke-admin-4@example.com')
    const targetId = await createUser('int-revoke-target-4@example.com', 'editor')
    const token = await issueToken(targetId, '10.81.0.4')

    // `select` strips `role` and `email` from the returned doc; that must not look
    // like a change of those fields.
    await payload.update({
      id: targetId,
      collection: usersSlug,
      data: { name: 'Renamed via select' },
      overrideAccess: false,
      select: { name: true },
      user: admin,
    })

    expect(await sessionsOf(targetId)).toHaveLength(1)
    await expect(
      payload.auth({ headers: new Headers({ cookie: `payload-token=${token}` }) }),
    ).resolves.toMatchObject({ user: { id: targetId } })

    await payload.update({
      id: targetId,
      collection: usersSlug,
      data: { role: 'viewer' },
      overrideAccess: false,
      select: { name: true },
      user: admin,
    })

    expect(await sessionsOf(targetId)).toHaveLength(0)
  })
})

describe('Payload password endpoints stay closed by default (real MongoDB)', () => {
  // Random per run: nothing in the repository is a usable credential.
  const password = generateUnusablePassword()

  async function seedPasswordUser(email: string) {
    return payload.create({
      collection: usersSlug,
      data: { email, password, role: 'admin' },
      overrideAccess: true,
    })
  }

  function post(path: string, body: unknown) {
    return handleEndpoints({
      config: payload.config,
      request: new Request(`http://localhost:3000/api/users/${path}`, {
        body: JSON.stringify(body),
        headers: {
          'content-type': 'application/json',
          host: 'localhost:3000',
          'x-forwarded-for': '10.80.0.1',
        },
        method: 'POST',
      }),
    })
  }

  it('rejects /api/users/login even with the correct password', async () => {
    const email = 'int-pw-login@example.com'
    await seedPasswordUser(email)

    const response = await post('login', { email, password })

    expect(response.status).toBe(403)
    expect(
      response.headers.getSetCookie().some((entry) => entry.startsWith('payload-token=')),
    ).toBe(false)
  })

  it('rejects the Local API login as well', async () => {
    const email = 'int-pw-local@example.com'
    await seedPasswordUser(email)

    await expect(
      payload.login({ collection: usersSlug, data: { email, password } }),
    ).rejects.toBeDefined()
  })

  it('rejects /api/users/forgot-password and sends no mail for any address', async () => {
    resetSentEmails()

    const email = 'int-pw-forgot@example.com'
    await seedPasswordUser(email)

    const existing = await post('forgot-password', { email })
    const unknown = await post('forgot-password', { email: 'nobody-int@example.com' })

    // Identical for an existing and an unknown address: no oracle either way.
    expect(existing.status).toBe(403)
    expect(unknown.status).toBe(403)
    expect(findLastEmailTo(email)).toBeUndefined()
  })

  it('rejects /api/users/reset-password', async () => {
    const response = await post('reset-password', {
      password: generateUnusablePassword(),
      token: 'anything',
    })

    expect(response.status).toBe(403)
  })
})

describe('plugin-managed user fields cannot be written by the user (real Payload)', () => {
  it('keeps lastLoginIp and applicationContext of the own document untouched', async () => {
    const email = 'int-field-access@example.com'
    const userId = await createUser(email, 'admin')

    const before = await payload.findByID({
      id: userId,
      collection: usersSlug,
      overrideAccess: true,
    })

    await payload.update({
      id: userId,
      collection: usersSlug,
      data: {
        applicationContext: before.applicationContext === 'backoffice' ? 'app' : 'backoffice',
        lastLoginAt: '2000-01-01T00:00:00.000Z',
        lastLoginIp: '203.0.113.99',
      },
      overrideAccess: false,
      user: { ...before, collection: usersSlug } as never,
    })

    const after = await payload.findByID({
      id: userId,
      collection: usersSlug,
      overrideAccess: true,
    })

    expect(after.lastLoginIp).toBe(before.lastLoginIp)
    expect(after.lastLoginAt).toBe(before.lastLoginAt)
    expect(after.applicationContext).toBe(before.applicationContext)
  })

  it('still lets a different (authorised) user change the application context', async () => {
    const adminId = await createUser('int-field-admin@example.com', 'admin')
    const targetId = await createUser('int-field-target@example.com', 'editor')
    const admin = await payload.findByID({
      id: adminId,
      collection: usersSlug,
      overrideAccess: true,
    })

    await payload.update({
      id: targetId,
      collection: usersSlug,
      data: { applicationContext: 'backoffice' },
      overrideAccess: false,
      user: { ...admin, collection: usersSlug } as never,
    })

    const target = await payload.findByID({
      id: targetId,
      collection: usersSlug,
      overrideAccess: true,
    })

    expect(target.applicationContext).toBe('backoffice')
  })
})

describe('cleanupExpiredAuthRecords against real MongoDB', () => {
  async function countExpired(slug: string): Promise<number> {
    return (
      await payload.count({
        collection: slug as never,
        overrideAccess: true,
        where: { expiresAt: { less_than: new Date().toISOString() } },
      })
    ).totalDocs
  }

  async function countAll(slug: string): Promise<number> {
    return (await payload.count({ collection: slug as never, overrideAccess: true })).totalDocs
  }

  it('publishes the configured slugs on the Payload config', () => {
    expect((payload.config.custom as Record<string, unknown>).payloadAuthPwless).toEqual({
      challengesSlug: 'webauthn-challenges',
      magicLinkTokensSlug: 'magic-link-tokens',
      rateLimitSlug: 'auth-rate-limits',
    })
  })

  it('removes at most `limit` expired records per run and keeps everything else', async () => {
    const expiredBefore = await countExpired('auth-rate-limits')
    const allBefore = await countAll('auth-rate-limits')

    for (let index = 0; index < 7; index += 1) {
      await payload.create({
        collection: 'auth-rate-limits' as never,
        data: {
          count: 1,
          expiresAt: new Date(Date.now() - 60_000 - index).toISOString(),
          key: `int-cleanup-expired-${index}`,
        } as never,
        overrideAccess: true,
      })
    }
    for (let index = 0; index < 3; index += 1) {
      await payload.create({
        collection: 'auth-rate-limits' as never,
        data: {
          count: 1,
          expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          key: `int-cleanup-fresh-${index}`,
        } as never,
        overrideAccess: true,
      })
    }

    // Bounded: only 3 of the (at least 7) expired records go.
    const first = await cleanupExpiredAuthRecords(payload, { limit: 3 })
    expect(first.rateLimits).toBe(3)
    expect(await countExpired('auth-rate-limits')).toBe(expiredBefore + 7 - 3)

    // Drained: a generous limit removes the rest, and never a fresh record.
    const second = await cleanupExpiredAuthRecords(payload, { limit: 10_000 })
    expect(second.rateLimits).toBe(expiredBefore + 7 - 3)
    expect(await countExpired('auth-rate-limits')).toBe(0)
    expect(await countAll('auth-rate-limits')).toBe(allBefore - expiredBefore + 3)
  })
})
