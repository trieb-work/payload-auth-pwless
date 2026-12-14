import type { Payload } from 'payload'

import { describe, expect, it, vi } from 'vitest'

import { cleanupExpiredAuthRecords } from './cleanupAuthRecords.js'

interface Call {
  collection: string
  limit?: number
  overrideAccess?: boolean
  sort?: string
  where?: unknown
}

/**
 * A Payload stand-in whose bulk `delete` is as unbounded as the real one: it
 * removes *everything* that matches `where`, ignoring any `limit` — so the
 * helper has to bound the work itself.
 */
function makePayload(args: {
  collections: string[]
  custom?: Record<string, unknown>
  expired?: Record<string, string[]>
  findImpl?: (call: Call) => unknown
}) {
  const finds: Call[] = []
  const deletes: Call[] = []
  const logger = { error: vi.fn(), info: vi.fn(), warn: vi.fn() }
  const expired = args.expired ?? {}

  const payload = {
    config: { collections: args.collections.map((slug) => ({ slug })), custom: args.custom },
    delete: vi.fn(async (call: Call) => {
      deletes.push(call)

      const ids = (call.where as { id?: { in?: string[] } } | undefined)?.id?.in

      // Like Payload: no `id in [...]` filter would mean "all expired".
      const matching = ids ?? expired[call.collection] ?? []

      return { docs: matching.map((id) => ({ id })) }
    }),
    find: vi.fn(async (call: Call) => {
      finds.push(call)

      if (args.findImpl) {
        return args.findImpl(call)
      }

      // `find` honours `limit`, which is the whole point.
      const ids = (expired[call.collection] ?? []).slice(0, call.limit)

      return { docs: ids.map((id) => ({ id })) }
    }),
    logger,
  } as unknown as Payload

  return { deletes, finds, logger, payload }
}

const allCollections = ['webauthn-challenges', 'magic-link-tokens', 'auth-rate-limits']

describe('cleanupExpiredAuthRecords', () => {
  it('finds expired ids first and deletes exactly those, per collection', async () => {
    const { deletes, finds, payload } = makePayload({
      collections: allCollections,
      expired: {
        'auth-rate-limits': ['r1'],
        'magic-link-tokens': ['m1', 'm2'],
        'webauthn-challenges': ['c1', 'c2', 'c3'],
      },
    })

    const removed = await cleanupExpiredAuthRecords(payload)

    expect(finds.map((call) => call.collection)).toEqual(allCollections)
    expect(removed).toEqual({ magicLinkTokens: 2, rateLimits: 1, webauthnChallenges: 3 })

    for (const call of finds) {
      // Adapter-agnostic on purpose: only Local API calls, no raw driver access.
      expect(call.overrideAccess).toBe(true)
      expect(call.limit).toBe(500)
      expect(call.where).toEqual({ expiresAt: { less_than: expect.any(String) } })
    }

    expect(deletes.map((call) => call.where)).toEqual([
      { id: { in: ['c1', 'c2', 'c3'] } },
      { id: { in: ['m1', 'm2'] } },
      { id: { in: ['r1'] } },
    ])
  })

  it('really bounds the work: a backlog larger than the limit is only partly removed', async () => {
    const backlog = Array.from({ length: 12 }, (_, index) => `id-${index}`)
    const { deletes, payload } = makePayload({
      collections: ['webauthn-challenges'],
      expired: { 'webauthn-challenges': backlog },
    })

    const removed = await cleanupExpiredAuthRecords(payload, { limit: 5 })

    expect(removed.webauthnChallenges).toBe(5)
    expect(deletes).toHaveLength(1)
    expect((deletes[0].where as { id: { in: string[] } }).id.in).toEqual(backlog.slice(0, 5))
  })

  it('never issues an unfiltered delete', async () => {
    const { deletes, payload } = makePayload({
      collections: allCollections,
      expired: { 'magic-link-tokens': ['m1'] },
    })

    await cleanupExpiredAuthRecords(payload)

    for (const call of deletes) {
      expect(call.where).toHaveProperty('id.in')
    }
  })

  it('skips the delete when nothing is expired', async () => {
    const { deletes, payload } = makePayload({ collections: allCollections })

    await expect(cleanupExpiredAuthRecords(payload)).resolves.toEqual({
      magicLinkTokens: 0,
      rateLimits: 0,
      webauthnChallenges: 0,
    })
    expect(deletes).toHaveLength(0)
  })

  it('honours explicitly passed slugs and the per-run limit', async () => {
    const { finds, payload } = makePayload({ collections: ['challenges', 'tokens', 'limits'] })

    await cleanupExpiredAuthRecords(payload, {
      challengesCollectionSlug: 'challenges',
      limit: 25,
      magicLinkTokensCollectionSlug: 'tokens',
      rateLimitCollectionSlug: 'limits',
    })

    expect(finds.map((call) => call.collection)).toEqual(['challenges', 'tokens', 'limits'])
    expect(finds[0].limit).toBe(25)
  })

  it('reads the slugs the plugin was configured with when none are passed', async () => {
    const { finds, payload } = makePayload({
      collections: ['c-slug', 't-slug', 'r-slug'],
      custom: {
        payloadAuthPwless: {
          challengesSlug: 'c-slug',
          magicLinkTokensSlug: 't-slug',
          rateLimitSlug: 'r-slug',
        },
      },
    })

    await cleanupExpiredAuthRecords(payload)

    expect(finds.map((call) => call.collection)).toEqual(['c-slug', 't-slug', 'r-slug'])
  })

  it('skips collections the app did not register (feature disabled)', async () => {
    const { finds, payload } = makePayload({
      collections: ['magic-link-tokens'],
      expired: { 'magic-link-tokens': ['m1', 'm2'] },
    })

    const removed = await cleanupExpiredAuthRecords(payload)

    expect(finds.map((call) => call.collection)).toEqual(['magic-link-tokens'])
    expect(removed).toEqual({ magicLinkTokens: 2, rateLimits: 0, webauthnChallenges: 0 })
  })

  it('keeps sweeping the other collections when one lookup fails', async () => {
    const { logger, payload } = makePayload({
      collections: allCollections,
      expired: { 'auth-rate-limits': ['r1'], 'magic-link-tokens': ['m1'] },
      findImpl: (call) => {
        if (call.collection === 'webauthn-challenges') {
          throw new Error('connection reset')
        }

        return { docs: [{ id: call.collection === 'magic-link-tokens' ? 'm1' : 'r1' }] }
      },
    })

    const removed = await cleanupExpiredAuthRecords(payload)

    expect(removed).toEqual({ magicLinkTokens: 1, rateLimits: 1, webauthnChallenges: 0 })
    expect(logger.error).toHaveBeenCalledWith(
      expect.objectContaining({ collection: 'webauthn-challenges' }),
      expect.stringContaining('cleanupExpiredAuthRecords'),
    )
  })
})
