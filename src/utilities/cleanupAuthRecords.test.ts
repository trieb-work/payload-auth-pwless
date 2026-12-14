import type { Payload } from 'payload'

import { describe, expect, it, vi } from 'vitest'

import { cleanupExpiredAuthRecords } from './cleanupAuthRecords'

interface DeleteCall {
  collection: string
  limit?: number
  overrideAccess?: boolean
  where?: unknown
}

function makePayload(args: { collections: string[]; deleteImpl?: (call: DeleteCall) => unknown }) {
  const calls: DeleteCall[] = []
  const logger = { error: vi.fn(), info: vi.fn(), warn: vi.fn() }

  const payload = {
    config: { collections: args.collections.map((slug) => ({ slug })) },
    delete: vi.fn(async (call: DeleteCall) => {
      calls.push(call)

      if (args.deleteImpl) {
        return args.deleteImpl(call)
      }

      return { docs: [{ id: '1' }, { id: '2' }] }
    }),
    logger,
  } as unknown as Payload

  return { calls, logger, payload }
}

const allCollections = ['webauthn-challenges', 'magic-link-tokens', 'auth-rate-limits']

describe('cleanupExpiredAuthRecords', () => {
  it('deletes expired records from every short-lived collection through the Local API', async () => {
    const { calls, payload } = makePayload({ collections: allCollections })

    const removed = await cleanupExpiredAuthRecords(payload)

    expect(calls.map((call) => call.collection)).toEqual(allCollections)
    expect(removed).toEqual({ magicLinkTokens: 2, rateLimits: 2, webauthnChallenges: 2 })

    for (const call of calls) {
      // Adapter-agnostic on purpose: no raw driver access, no collection
      // creation — just a filtered delete, which every adapter implements.
      expect(call.overrideAccess).toBe(true)
      expect(call.limit).toBe(500)
      expect(call.where).toEqual({ expiresAt: { less_than: expect.any(String) } })
    }
  })

  it('honours the configured slugs and the per-run limit', async () => {
    const { calls, payload } = makePayload({ collections: ['challenges', 'tokens', 'limits'] })

    await cleanupExpiredAuthRecords(payload, {
      challengesCollectionSlug: 'challenges',
      limit: 25,
      magicLinkTokensCollectionSlug: 'tokens',
      rateLimitCollectionSlug: 'limits',
    })

    expect(calls.map((call) => call.collection)).toEqual(['challenges', 'tokens', 'limits'])
    expect(calls[0].limit).toBe(25)
  })

  it('skips collections the app did not register (feature disabled)', async () => {
    const { calls, payload } = makePayload({ collections: ['magic-link-tokens'] })

    const removed = await cleanupExpiredAuthRecords(payload)

    expect(calls.map((call) => call.collection)).toEqual(['magic-link-tokens'])
    expect(removed).toEqual({ magicLinkTokens: 2, rateLimits: 0, webauthnChallenges: 0 })
  })

  it('keeps sweeping the other collections when one delete fails', async () => {
    const { logger, payload } = makePayload({
      collections: allCollections,
      deleteImpl: (call) => {
        if (call.collection === 'webauthn-challenges') {
          throw new Error('connection reset')
        }

        return { docs: [{ id: '1' }] }
      },
    })

    const removed = await cleanupExpiredAuthRecords(payload)

    expect(removed).toEqual({ magicLinkTokens: 1, rateLimits: 1, webauthnChallenges: 0 })
    expect(logger.error).toHaveBeenCalledWith(
      expect.objectContaining({ collection: 'webauthn-challenges' }),
      expect.stringContaining('cleanupExpiredAuthRecords'),
    )
  })

  it('reports zero when the delete returns no documents', async () => {
    const { payload } = makePayload({ collections: allCollections, deleteImpl: () => ({}) })

    await expect(cleanupExpiredAuthRecords(payload)).resolves.toEqual({
      magicLinkTokens: 0,
      rateLimits: 0,
      webauthnChallenges: 0,
    })
  })
})
