import { describe, expect, it, vi } from 'vitest'

import { createMockPayload, type MockPayload } from '../../tests/helpers/mockPayload'
import { consumeRateLimit, hashRateLimitKey, rateLimitIdentifier } from './rateLimiter'

const COLLECTION = 'auth-rate-limits'

function makePayload(dbName: 'mock' | 'mongoose' = 'mongoose'): MockPayload {
  return createMockPayload({ dbName }).payload
}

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
    const counters = await payload.find({ collection: COLLECTION })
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
