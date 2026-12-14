import type { Payload } from 'payload'

interface TtlIndexTarget {
  collection: string
  /** Date field the TTL index is created on. */
  field: string
  name: string
}

interface MongoIndexCollectionLike {
  createIndex: (keys: Record<string, number>, options: Record<string, unknown>) => Promise<string>
}

interface MongooseConnectionLike {
  connection?: {
    db?: {
      collection: (name: string) => MongoIndexCollectionLike
    }
  }
}

/**
 * Creates MongoDB TTL indexes for collections that hold short-lived data
 * (challenges, magic link tokens, rate limit counters).
 *
 * Payload's field config has no notion of `expireAfterSeconds`, and a Payload
 * job requires `jobs.autoRun`/cron which many deployments do not run, so the
 * index is created directly on the adapter. Expiry is only cleanup: every query
 * in this plugin also filters on `expiresAt`, so a delayed TTL sweep can never
 * resurrect an expired challenge or token.
 */
export async function ensureTtlIndexes(payload: Payload, targets: TtlIndexTarget[]): Promise<void> {
  if (payload.db.name !== 'mongoose') {
    return
  }

  const db = (payload.db as unknown as MongooseConnectionLike).connection?.db

  if (!db) {
    return
  }

  for (const target of targets) {
    try {
      await db
        .collection(target.collection)
        .createIndex({ [target.field]: 1 }, { name: target.name, expireAfterSeconds: 0 })
    } catch (error) {
      payload.logger.error(
        { collection: target.collection, err: error },
        'Failed to ensure TTL index',
      )
    }
  }
}
