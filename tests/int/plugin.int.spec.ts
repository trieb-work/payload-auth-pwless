import type { Payload, PayloadRequest } from 'payload'

import { getPayload, handleEndpoints } from 'payload'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { findLastEmailTo, resetSentEmails } from '../../dev/helpers/testEmailAdapter'
import config from '../../dev/payload.config'
import { createMagicLinkEndpoints } from '../../src/endpoints/magic-link'
import { resolveOptions } from '../../src/types'
import { generateUnusablePassword } from '../../src/utilities/passwords'
import { hashToken } from '../../src/utilities/tokens'

let payload: Payload

const options = resolveOptions({
  access: { allowedRoles: ['admin', 'editor'] },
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

  it('rate limits magic link requests in the database', async () => {
    resetSentEmails()
    const email = 'int-limited@example.com'
    await createUser(email, 'admin')

    const limitedOptions = resolveOptions({
      rateLimit: { magicLinkRequestPerEmail: { max: 1, windowSeconds: 900 } },
      serverURL: 'http://localhost:3000',
    })

    const handler = createMagicLinkEndpoints(limitedOptions).find(
      (entry) => entry.path === '/auth/magic-link/request',
    )!.handler

    const first = await handler(makeRequest({ email }))
    const second = await handler(makeRequest({ email }))

    expect(first.status).toBe(200)
    expect(second.status).toBe(429)

    const counters = await payload.find({
      collection: 'auth-rate-limits',
      overrideAccess: true,
    })

    expect(counters.docs.length).toBeGreaterThan(0)
    // Only hashed buckets are stored — no plaintext addresses.
    expect(JSON.stringify(counters.docs)).not.toContain(email)
  })

  it('does not create accounts for unknown addresses', async () => {
    const handler = magicLinkHandler('/auth/magic-link/request')
    const before = await payload.count({ collection: usersSlug })

    await handler(makeRequest({ email: 'brand-new-person@example.com' }))

    const after = await payload.count({ collection: usersSlug })
    expect(after.totalDocs).toBe(before.totalDocs)
  })
})
