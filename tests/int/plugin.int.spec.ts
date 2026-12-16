import type { Payload, PayloadRequest } from 'payload'

import { getPayload } from 'payload'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

import config from '../../dev/payload.config'
import { createMagicLinkEndpoints } from '../../src/endpoints/magic-link'
import { resolveOptions } from '../../src/types'
import { cleanupExpiredAuthRecords } from '../../src/utilities/cleanupAuthRecords'
import { asLoosePayload } from '../../src/utilities/loosePayload'
import { cleanupExpiredSessions, createSession } from '../../src/utilities/session'

let payload: Payload

function makeRequest(body: unknown): PayloadRequest {
  return {
    headers: new Headers(),
    json: async () => body,
    payload,
  } as unknown as PayloadRequest
}

beforeAll(async () => {
  payload = await getPayload({ config })
})

afterAll(async () => {
  await payload.destroy?.()
})

describe('authPlugin against a real Payload + Mongo instance', () => {
  it('registers the webauthn-credentials and sessions collections', () => {
    const slugs = payload.config.collections.map((c) => c.slug)
    expect(slugs).toContain('webauthn-credentials')
    expect(slugs).toContain('sessions')
  })

  it('extends the users collection with plugin fields', () => {
    const users = payload.config.collections.find((c) => c.slug === 'users')
    const fieldNames = (users?.fields || []).map((f) => ('name' in f ? f.name : undefined))
    expect(fieldNames).toEqual(expect.arrayContaining(['applicationContext', 'lastLoginAt']))
    // The `socialAccounts` field only exists when OAuth is enabled, which is
    // off by default.
    expect(fieldNames).not.toContain('socialAccounts')
  })

  it('auto-creates a user on first magic-link request and persists it', async () => {
    const options = resolveOptions({ contexts: { app: {} }, magicLink: { autoCreateUsers: true } })
    const endpoints = createMagicLinkEndpoints(options)
    const requestEndpoint = endpoints.find((e) => e.path === '/auth/magic-link/request')!

    const email = 'int-test-user@example.com'
    const response = await requestEndpoint.handler(makeRequest({ email }))
    expect(response.status).toBe(200)

    const result = await asLoosePayload(payload).find({
      collection: 'users',
      where: { email: { equals: email } },
    })
    expect(result.docs).toHaveLength(1)
  })

  it('creates and cleans up a real session document', async () => {
    const created = await asLoosePayload(payload).create({
      collection: 'users',
      data: { email: 'session-int-test@example.com' },
    })

    await createSession({
      payload,
      sessionsSlug: 'sessions',
      tokenConfig: {
        accessTokenLifetime: 900,
        defaultSessionLifetime: -1, // already expired
        magicLinkValidity: 900,
        sessionLifetimes: {},
      },
      user: { id: String(created.id), email: created.email as string },
      usersSlug: 'users',
    })

    const before = await asLoosePayload(payload).find({ collection: 'sessions' })
    expect(before.docs.length).toBeGreaterThan(0)

    const deletedCount = await cleanupExpiredSessions(payload, 'sessions')
    expect(deletedCount).toBeGreaterThan(0)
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

describe('session revocation hook against a real payload.update', () => {
  // Drives the real `afterChange` chain, so it proves Payload hands the hook
  // `operation`, `previousDoc` and `data` in the shape the hook relies on.
  async function updateAndCountRevocations(
    email: string,
    data: Record<string, unknown>,
  ): Promise<number> {
    const created = await asLoosePayload(payload).create({
      collection: 'users',
      data: { email, password: 'a-long-random-password-for-tests' },
      overrideAccess: true,
    })

    const info = vi.spyOn(payload.logger, 'info')

    try {
      await payload.update({ id: created.id, collection: 'users', data, overrideAccess: true })

      return info.mock.calls.filter(([, message]) =>
        String(message).includes('all sessions revoked'),
      ).length
    } finally {
      info.mockRestore()
    }
  }

  it('revokes the sessions when the email changes', async () => {
    expect(
      await updateAndCountRevocations('revoke-email@example.com', {
        email: 'revoke-email-changed@example.com',
      }),
    ).toBe(1)
  })

  it('leaves the sessions alone when only an untracked field changes', async () => {
    expect(
      await updateAndCountRevocations('revoke-untracked@example.com', { name: 'Renamed' }),
    ).toBe(0)
  })
})
