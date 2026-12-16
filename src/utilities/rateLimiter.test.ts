import { createHash } from 'crypto'
import { describe, expect, it, vi } from 'vitest'

import { createMockPayload, type MockPayload } from '../../tests/helpers/mockPayload.js'
import {
  consumeRateLimit,
  emailReference,
  hashRateLimitKey,
  rateLimitIdentifier,
} from './rateLimiter.js'

const COLLECTION = 'auth-rate-limits'

function makePayload(dbName: 'mock' | 'mongoose' = 'mongoose'): MockPayload {
  return createMockPayload({ dbName, lockedCollections: [COLLECTION] }).payload
}

describe('keyed hashing', () => {
  it('is not reversible by hashing candidate addresses once a secret is used', () => {
    const identifier = 'magic-link:send:email:user@example.com'
    const plainSha = createHash('sha256').update(identifier).digest('hex').slice(0, 40)

    expect(hashRateLimitKey(identifier)).toBe(plainSha)
    expect(hashRateLimitKey(identifier, 'secret-a')).not.toBe(plainSha)
    expect(hashRateLimitKey(identifier, 'secret-a')).not.toBe(
      hashRateLimitKey(identifier, 'secret-b'),
    )
    expect(hashRateLimitKey(identifier, 'secret-a')).toBe(hashRateLimitKey(identifier, 'secret-a'))
  })

  it('builds log references that never contain the address and ignore casing', () => {
    const reference = emailReference('secret-a', ' User@Example.com ')

    expect(reference).toHaveLength(12)
    expect(reference).not.toContain('example')
    expect(reference).toBe(emailReference('secret-a', 'user@example.com'))
  })
})

describe('hashRateLimitKey', () => {
  it('does not leak the identifier', () => {
    const hashed = hashRateLimitKey('magic-link:request:email:user@example.com')

    expect(hashed).not.toContain('user@example.com')
    expect(hashed).toHaveLength(40)
  })

  it('is stable and namespaced', () => {
    expect(rateLimitIdentifier('magic-link', 'a@b.test')).toBe('magic-link:a@b.test')
    expect(hashRateLimitKey('same')).toBe(hashRateLimitKey('same'))
  })
})

describe('consumeRateLimit (atomic MongoDB path)', () => {
  it('allows requests up to the limit and blocks the next one', async () => {
    const payload = makePayload()

    for (let i = 0; i < 3; i += 1) {
      const result = await consumeRateLimit({
        collection: COLLECTION,
        identifier: 'scope:subject',
        max: 3,
        payload: payload as never,
        windowSeconds: 900,
      })
      expect(result.allowed).toBe(true)
      expect(result.remaining).toBe(2 - i)
    }

    const blocked = await consumeRateLimit({
      collection: COLLECTION,
      identifier: 'scope:subject',
      max: 3,
      payload: payload as never,
      windowSeconds: 900,
    })

    expect(blocked.allowed).toBe(false)
    expect(blocked.remaining).toBe(0)
    expect(blocked.retryAfterSeconds).toBeGreaterThan(0)
  })

  it('keeps separate buckets per identifier', async () => {
    const payload = makePayload()

    await consumeRateLimit({
      collection: COLLECTION,
      identifier: 'email:a@example.com',
      max: 1,
      payload: payload as never,
      windowSeconds: 900,
    })

    const other = await consumeRateLimit({
      collection: COLLECTION,
      identifier: 'email:b@example.com',
      max: 1,
      payload: payload as never,
      windowSeconds: 900,
    })

    expect(other.allowed).toBe(true)
  })

  it('starts a fresh budget in the next window', async () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-01-01T00:00:00Z'))

    try {
      const payload = makePayload()
      const limit = {
        collection: COLLECTION,
        identifier: 'window:subject',
        max: 1,
        payload: payload as never,
        windowSeconds: 60,
      }

      expect((await consumeRateLimit(limit)).allowed).toBe(true)
      expect((await consumeRateLimit(limit)).allowed).toBe(false)

      vi.setSystemTime(new Date('2026-01-01T00:02:00Z'))

      const nextWindow = await consumeRateLimit(limit)
      expect(nextWindow.allowed).toBe(true)
      expect(nextWindow.retryAfterSeconds).toBeGreaterThan(0)
    } finally {
      vi.useRealTimers()
    }
  })

  it('does not fail the login flow when the counter storage is broken', async () => {
    const broken = {
      db: {
        name: 'mongoose',
        connection: {
          db: {
            collection: () => ({
              findOneAndUpdate: () => Promise.reject(new Error('db down')),
            }),
          },
        },
      },
      logger: { error: () => {}, info: () => {}, warn: () => {} },
    }

    const result = await consumeRateLimit({
      collection: COLLECTION,
      identifier: 'scope:subject',
      max: 1,
      payload: broken as never,
      windowSeconds: 900,
    })

    expect(result.allowed).toBe(true)
  })
})

describe('consumeRateLimit (disabled)', () => {
  it('does not write a counter when the limiter is switched off', async () => {
    const payload = makePayload()

    for (let i = 0; i < 5; i += 1) {
      const result = await consumeRateLimit({
        collection: COLLECTION,
        enabled: false,
        identifier: 'disabled:subject',
        max: 1,
        payload: payload as never,
        windowSeconds: 900,
      })

      expect(result.allowed).toBe(true)
    }

    // No database write for a limit that is not enforced.
    expect(payload.db as unknown).toBeDefined()
    const counters = await payload.find({ collection: COLLECTION, overrideAccess: true })
    expect(counters.docs).toHaveLength(0)
  })
})

describe('consumeRateLimit (storage failure)', () => {
  it('degrades to a per-instance window instead of allowing everything', async () => {
    const broken = {
      db: {
        name: 'mongoose',
        connection: {
          db: {
            collection: () => ({
              findOneAndUpdate: () => Promise.reject(new Error('db down')),
            }),
          },
        },
      },
      logger: { error: () => {}, info: () => {}, warn: () => {} },
    }

    const args = {
      collection: COLLECTION,
      identifier: `fallback:${Date.now()}-${Math.random()}`,
      max: 1,
      payload: broken as never,
      windowSeconds: 900,
    }

    expect((await consumeRateLimit(args)).allowed).toBe(true)
    // The in-memory backstop still limits, even though the store is down.
    expect((await consumeRateLimit(args)).allowed).toBe(false)
  })
})

describe('consumeRateLimit (adapter-independent fallback)', () => {
  it('enforces the limit without the mongoose adapter', async () => {
    const payload = makePayload('mock')

    for (let i = 0; i < 2; i += 1) {
      const result = await consumeRateLimit({
        collection: COLLECTION,
        identifier: 'fallback:subject',
        max: 2,
        payload: payload as never,
        windowSeconds: 900,
      })
      expect(result.allowed).toBe(true)
    }

    const blocked = await consumeRateLimit({
      collection: COLLECTION,
      identifier: 'fallback:subject',
      max: 2,
      payload: payload as never,
      windowSeconds: 900,
    })

    expect(blocked.allowed).toBe(false)
  })
})

describe('consumeRateLimit (bounded in-memory fallback)', () => {
  function brokenPayload(): MockPayload {
    const payload = makePayload()
    payload.db.connection.db.collection = () => ({
      findOneAndUpdate: async () => {
        throw new Error('store down')
      },
    })
    return payload
  }

  it('evicts the oldest windows instead of growing without bound', async () => {
    const payload = brokenPayload()
    const consume = (identifier: string) =>
      consumeRateLimit({
        collection: COLLECTION,
        identifier,
        max: 1,
        payload: payload as never,
        windowSeconds: 900,
      })

    expect((await consume('bound:first')).allowed).toBe(true)
    expect((await consume('bound:first')).allowed).toBe(false)

    // A flood of distinct subjects, all inside their window. The map is capped
    // at 5000 entries, so the oldest one (`bound:first`) has to make room.
    for (let index = 0; index < 5100; index += 1) {
      await consume(`bound:spray:${index}`)
    }

    // Its budget was dropped with it, so it is counted from scratch again.
    expect((await consume('bound:first')).allowed).toBe(true)
    // A recent subject is still limited.
    expect((await consume('bound:spray:5099')).allowed).toBe(false)
  })
})

describe('consumeRateLimit (collection that denies request-level access)', () => {
  it('persists counters through the Local API with overrideAccess', async () => {
    const { payload, store } = createMockPayload({
      dbName: 'mock',
      lockedCollections: [COLLECTION],
    })

    for (let i = 0; i < 4; i += 1) {
      await consumeRateLimit({
        collection: COLLECTION,
        identifier: 'locked:subject',
        max: 3,
        payload: payload as never,
        windowSeconds: 900,
      })
    }

    // A swallowed Forbidden would leave no counter and never block anybody.
    expect(store[COLLECTION]).toHaveLength(1)
    expect(store[COLLECTION][0].count).toBe(4)
  })
})
