import type { Payload, PayloadRequest } from 'payload'

import { createHash } from 'crypto'

import { asLoosePayload } from './loosePayload'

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
 * Hashes a rate limit identifier so plain email addresses and IPs are not
 * stored in the database. The hash is truncated: it only needs to be stable,
 * not collision resistant against a targeted attacker who already knows the
 * input.
 */
export function hashRateLimitKey(identifier: string): string {
  return createHash('sha256').update(identifier).digest('hex').slice(0, 40)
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
  identifier: string
  max: number
  payload: Payload
  req?: PayloadRequest
  windowSeconds: number
}): Promise<RateLimitResult> {
  const { collection, identifier, max, payload, req, windowSeconds } = args

  const nowMs = Date.now()
  const windowMs = Math.max(1, windowSeconds) * 1000
  const windowIndex = Math.floor(nowMs / windowMs)
  const windowEndsAtMs = (windowIndex + 1) * windowMs
  const expiresAt = new Date(windowEndsAtMs)
  const retryAfterSeconds = Math.max(1, Math.ceil((windowEndsAtMs - nowMs) / 1000))
  const key = `${hashRateLimitKey(identifier)}:${windowIndex}`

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
      // A broken limiter must not take the login flow down. Log and allow:
      // losing the limiter is a availability/abuse tradeoff, blocking every
      // login on a transient database hiccup is worse.
      payload.logger.error({ err: error, key }, 'Rate limit counter update failed')
      return { allowed: true, limit: max, remaining: max, retryAfterSeconds }
    }
  } else {
    count = await consumeWithLocalApi({ collection, expiresAt, key, payload, req })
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
    where: { key: { equals: key } },
  })

  const doc = existing.docs[0]

  if (!doc) {
    try {
      await loose.create({
        collection,
        data: { count: 1, expiresAt: expiresAt.toISOString(), key },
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
    })
  }

  return nextCount
}

/**
 * Builds the standard rate limit response body/headers for a blocked request.
 */
export function rateLimitHeaders(result: RateLimitResult): Record<string, string> {
  return {
    'Retry-After': String(result.retryAfterSeconds),
    'X-RateLimit-Limit': String(result.limit),
    'X-RateLimit-Remaining': String(result.remaining),
    'X-RateLimit-Reset': String(Math.ceil(Date.now() / 1000) + result.retryAfterSeconds),
  }
}
