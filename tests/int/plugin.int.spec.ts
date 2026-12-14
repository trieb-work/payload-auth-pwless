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
import { hashToken, signMagicLinkToken } from '../../src/utilities/tokens'

let payload: Payload

const options = resolveOptions({
  access: { allowedRoles: ['admin', 'editor'] },
  serverURL: 'http://localhost:3000',
})

const usersSlug = 'users'

beforeAll(async () => {
  payload = await getPayload({ config })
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

describe('the 0.2.0 flows now end in a Payload-native session (real MongoDB)', () => {
  it('magic link verify: Payload accepts, refreshes and revokes the session like a native login', async () => {
    const email = 'int-parity@example.com'
    const userId = await createUser(email, 'admin')

    // The request half is unchanged in this layer; mint the single-use record
    // it would have stored, then verify through the endpoint.
    const token = await signMagicLinkToken({ email })
    await payload.create({
      collection: 'magic-link-tokens',
      data: {
        email,
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
        tokenHash: hashToken(token),
        user: userId,
      },
      overrideAccess: true,
    })

    const verify = createMagicLinkEndpoints(options).find(
      (entry) => entry.path === '/auth/magic-link/verify',
    )!.handler
    const verifyResponse = await verify(makeRequestFrom({ token }, '10.81.0.1'))
    expect(verifyResponse.status).toBe(200)

    const sessionCookie = verifyResponse.headers
      .getSetCookie()
      .find((cookie) => cookie.startsWith('payload-token='))!
    const accessToken = /payload-token=([^;]+)/.exec(sessionCookie)![1]

    // 1. Payload's OWN JWT strategy accepts the token.
    const authResult = await payload.auth({
      headers: new Headers({ cookie: `payload-token=${accessToken}` }),
    })
    expect(authResult.user?.id).toBe(userId)

    // 2. The session id is persisted in the user's `sessions` array.
    const stored = (await payload.db.findOne({
      collection: usersSlug,
      where: { id: { equals: userId } },
    })) as unknown as { sessions?: { id: string }[] }
    const claims = JSON.parse(
      Buffer.from(accessToken.split('.')[1], 'base64url').toString('utf8'),
    ) as { exp: number; sid: string }
    expect(stored.sessions).toHaveLength(1)
    expect(claims.sid).toBe(stored.sessions![0].id)

    // 3. A second click on the same link is refused (single use).
    expect((await verify(makeRequestFrom({ token }, '10.81.0.2'))).status).toBe(401)

    // 4. Payload's own refresh endpoint refreshes the session.
    const refreshResponse = await handleEndpoints({
      config: payload.config,
      request: new Request('http://localhost:3000/api/users/refresh-token', {
        headers: { cookie: `payload-token=${accessToken}`, host: 'localhost:3000' },
        method: 'POST',
      }),
    })
    expect(refreshResponse.status).toBe(200)

    const refreshedToken = /payload-token=([^;]+)/.exec(
      refreshResponse.headers.getSetCookie().find((cookie) => cookie.startsWith('payload-token='))!,
    )![1]

    // 5. Payload's own logout revokes it, and the token is dead afterwards.
    const logoutResponse = await handleEndpoints({
      config: payload.config,
      request: new Request('http://localhost:3000/api/users/logout', {
        headers: { cookie: `payload-token=${refreshedToken}`, host: 'localhost:3000' },
        method: 'POST',
      }),
    })
    expect(logoutResponse.status).toBe(200)

    await expect(
      payload.auth({ headers: new Headers({ cookie: `payload-token=${refreshedToken}` }) }),
    ).resolves.toMatchObject({ user: null })
  })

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
