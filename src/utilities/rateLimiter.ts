import type { Payload, PayloadRequest } from 'payload'

import { createHash, createHmac } from 'crypto'

import { asLoosePayload } from './loosePayload.js'

/**
 * Fixed-window rate limiting backed by the database.
 *
 * In-memory counters are useless on serverless: every cold start, every
 * instance and every region has its own map, and a request that hits a new
 * instance resets the window. Counters therefore live in a Payload collection
 * that carries a MongoDB TTL index, which makes the limit identical for every
 * instance that shares the database.
 *
 * The counter is incremented with a single atomic `findOneAndUpdate` on the
 * MongoDB adapter. Other adapters fall back to a read-then-write implementation
 * which is approximate under concurrency but still enforces the limit to within
 * a small number of requests.
 *
 * If the counter store itself fails, the limiter degrades to a per-instance
 * in-memory window instead of allowing everything: a database hiccup must not
 * turn into "no limits at all", and it must not lock everybody out of login
 * either.
 */
export interface RateLimitResult {
  allowed: boolean
  /** Configured maximum for the window. */
  limit: number
  /** Requests left in the current window. */
  remaining: number
  /** Seconds until the window resets. */
  retryAfterSeconds: number
}

interface RateLimitDoc {
  count?: number
  expiresAt?: Date | string
}

interface MongoCollectionLike {
  findOneAndUpdate: (
    filter: Record<string, unknown>,
    update: Record<string, unknown>,
    options: Record<string, unknown>,
  ) => Promise<{ value: null | RateLimitDoc } | null | RateLimitDoc>
}

interface MongooseConnectionLike {
  connection?: {
    db?: {
      collection: (name: string) => MongoCollectionLike
    }
  }
}

/**
 * Per-instance fallback used only when the counter store is unavailable.
 *
 * Hard-bounded at `FALLBACK_WINDOW_LIMIT` entries so a long outage (or someone
 * spraying distinct subjects while it lasts) cannot grow the process
 * unboundedly: expired windows go first, then the oldest entries. Evicting a
 * live entry resets that subject's in-memory budget, which is the deliberate
 * trade-off against unbounded memory.
 */
const FALLBACK_WINDOW_LIMIT = 5000
const fallbackCounters = new Map<string, { count: number; resetAt: number }>()

function consumeFallback(key: string, windowMs: number, nowMs: number): number {
  const existing = fallbackCounters.get(key)

  if (!existing || nowMs > existing.resetAt) {
    fallbackCounters.delete(key)

    if (fallbackCounters.size >= FALLBACK_WINDOW_LIMIT) {
      for (const [entryKey, entry] of fallbackCounters) {
        if (nowMs > entry.resetAt) {
          fallbackCounters.delete(entryKey)
        }
      }
    }

    // Still full of live windows: drop the oldest entries (Map iteration order
    // is insertion order) until there is room for this one.
    while (fallbackCounters.size >= FALLBACK_WINDOW_LIMIT) {
      const oldest = fallbackCounters.keys().next()

      if (oldest.done) {
        break
      }

      fallbackCounters.delete(oldest.value)
    }

    fallbackCounters.set(key, { count: 1, resetAt: nowMs + windowMs })
    return 1
  }

  existing.count += 1
  return existing.count
}

/**
 * Hashes a rate limit identifier so plain email addresses and IPs are not
 * stored in the database or written to logs.
 *
 * With a `secret` (the plugin always passes `payload.secret`) the digest is an
 * HMAC, so a leaked counter collection or log stream cannot be reversed by
 * hashing a list of candidate addresses — an unsalted SHA-256 of an email is
 * dictionary-reversible. The digest is truncated: it only needs to be stable.
 */
export function hashRateLimitKey(identifier: string, secret?: string): string {
  const digest =
    secret ? createHmac('sha256', `payload-auth-pwless:rate-limit:${secret}`) : createHash('sha256')

  return digest.update(identifier).digest('hex').slice(0, 40)
}

/**
 * Short, keyed reference to an email address for log lines, so audit output
 * never contains the raw address. Correlatable within one log stream, not
 * reversible by hashing candidate addresses.
 */
export function emailReference(secret: string, email: string): string {
  return hashRateLimitKey(email.toLowerCase().trim(), secret).slice(0, 12)
}

/**
 * Builds a stable identifier for an action + subject pair.
 */
export function rateLimitIdentifier(scope: string, subject: string): string {
  return `${scope}:${subject}`
}

function getMongoCollection(payload: Payload, collection: string): MongoCollectionLike | null {
  if (payload.db.name !== 'mongoose') {
    return null
  }

  const db = (payload.db as unknown as MongooseConnectionLike).connection?.db
  return db ? db.collection(collection) : null
}

/**
 * Consumes one unit from the bucket for `identifier`.
 *
 * @param identifier Namespaced identifier, e.g. `magic-link:email:user@example.com`.
 */
export async function consumeRateLimit(args: {
  collection: string
  /** Set to `false` to skip the limiter entirely (no counter write). */
  enabled?: boolean
  identifier: string
  max: number
  payload: Payload
  req?: PayloadRequest
  windowSeconds: number
}): Promise<RateLimitResult> {
  const { collection, enabled = true, identifier, max, payload, req, windowSeconds } = args

  const nowMs = Date.now()
  const windowMs = Math.max(1, windowSeconds) * 1000
  const windowIndex = Math.floor(nowMs / windowMs)
  const windowEndsAtMs = (windowIndex + 1) * windowMs
  const expiresAt = new Date(windowEndsAtMs)
  const retryAfterSeconds = Math.max(1, Math.ceil((windowEndsAtMs - nowMs) / 1000))
  const key = `${hashRateLimitKey(identifier, payload.secret)}:${windowIndex}`

  if (!enabled) {
    // Rate limiting is switched off: do not write a counter we never read.
    return { allowed: true, limit: max, remaining: max, retryAfterSeconds }
  }

  let count = 1

  const mongoCollection = getMongoCollection(payload, collection)

  if (mongoCollection) {
    try {
      const updated = await mongoCollection.findOneAndUpdate(
        { key },
        {
          $inc: { count: 1 },
          $setOnInsert: { createdAt: new Date(nowMs), expiresAt, key, updatedAt: new Date(nowMs) },
        },
        { returnDocument: 'after', upsert: true },
      )

      const doc = updated && 'value' in updated ? updated.value : updated

      count = typeof doc?.count === 'number' && doc.count > 0 ? doc.count : 1
    } catch (error) {
      payload.logger.error({ err: error, key }, 'Rate limit counter update failed')
      count = consumeFallback(key, windowMs, nowMs)
    }
  } else {
    try {
      count = await consumeWithLocalApi({ collection, expiresAt, key, payload, req })
    } catch (error) {
      payload.logger.error({ err: error, key }, 'Rate limit counter update failed')
      count = consumeFallback(key, windowMs, nowMs)
    }
  }

  const remaining = Math.max(0, max - count)

  return {
    allowed: count <= max,
    limit: max,
    remaining,
    retryAfterSeconds,
  }
}

/**
 * Adapter-independent fallback: read the current window document, then create
 * or increment it through the Local API.
 */
async function consumeWithLocalApi(args: {
  collection: string
  expiresAt: Date
  key: string
  payload: Payload
  req?: PayloadRequest
}): Promise<number> {
  const { collection, expiresAt, key, payload } = args
  const loose = asLoosePayload(payload)

  const existing = await loose.find({
    collection,
    depth: 0,
    limit: 1,
    // The counter collection denies all request-level access (internal); this
    // is the plugin itself writing it. Explicit rather than relying on the
    // Local API default.
    overrideAccess: true,
    where: { key: { equals: key } },
  })

  const doc = existing.docs[0]

  if (!doc) {
    try {
      await loose.create({
        collection,
        data: { count: 1, expiresAt: expiresAt.toISOString(), key },
        overrideAccess: true,
      })
      return 1
    } catch {
      // Lost a race with a concurrent request — fall through to increment.
    }
  }

  const currentCount = typeof doc?.count === 'number' ? doc.count : 1
  const nextCount = currentCount + 1

  if (doc) {
    await loose.update({
      id: doc.id,
      collection,
      data: { count: nextCount },
      overrideAccess: true,
    })
  }

  return nextCount
}

/**
 * Builds the standard rate limit response headers for a blocked request.
 */
export function rateLimitHeaders(result: RateLimitResult): Record<string, string> {
  return {
    'Retry-After': String(result.retryAfterSeconds),
    'X-RateLimit-Limit': String(result.limit),
    'X-RateLimit-Remaining': String(result.remaining),
    'X-RateLimit-Reset': String(Math.ceil(Date.now() / 1000) + result.retryAfterSeconds),
  }
}
