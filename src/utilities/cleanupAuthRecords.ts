import type { Payload } from 'payload'

import {
  DEFAULT_CHALLENGES_COLLECTION_SLUG,
  DEFAULT_MAGIC_LINK_TOKENS_COLLECTION_SLUG,
  DEFAULT_RATE_LIMITS_COLLECTION_SLUG,
  PLUGIN_CONFIG_KEY,
} from '../types.js'
import { asLoosePayload } from './loosePayload.js'

/**
 * Collections the cleanup helper sweeps, in the order it sweeps them.
 */
export interface AuthCleanupOptions {
  /**
   * Slug of the WebAuthn challenge collection. Defaults to the slug the plugin
   * was configured with (read from `payload.config.custom`), else
   * `'webauthn-challenges'`.
   */
  challengesCollectionSlug?: string
  /**
   * Upper bound of records removed **per collection and run**, so a first run on
   * a long-neglected database cannot turn into an unbounded delete. Call the
   * helper repeatedly (every result at the limit means there may be more) to
   * drain a larger backlog.
   * @default 500
   */
  limit?: number
  /**
   * Slug of the magic link token collection. Defaults to the slug the plugin was
   * configured with, else `'magic-link-tokens'`.
   */
  magicLinkTokensCollectionSlug?: string
  /**
   * Slug of the rate limit counter collection. Defaults to the slug the plugin
   * was configured with, else `'auth-rate-limits'`.
   */
  rateLimitCollectionSlug?: string
}

/**
 * Number of records removed per collection.
 */
export interface AuthCleanupResult {
  magicLinkTokens: number
  rateLimits: number
  webauthnChallenges: number
}

export const DEFAULT_AUTH_CLEANUP_LIMIT = 500

/**
 * Deletes expired WebAuthn challenges, magic link tokens and rate limit
 * counters.
 *
 * **Why this exists.** On MongoDB the plugin creates a TTL index on `expiresAt`
 * for those three collections on `onInit`, and the database removes expired
 * documents by itself. TTL indexes are a MongoDB feature: on Postgres, SQLite or
 * any other adapter nothing ever sweeps those tables, so they grow forever.
 * This helper is adapter-agnostic — it goes through Payload's Local API, so it
 * works on every adapter — and is meant to be called from a Payload job, a cron
 * entry or a serverless scheduled function:
 *
 * ```ts
 * // e.g. a Payload job, a cron route or `payload.jobs.run()`
 * import { cleanupExpiredAuthRecords } from '@trieb.work/payload-auth-pwless'
 *
 * const removed = await cleanupExpiredAuthRecords(payload)
 * payload.logger.info({ removed }, 'swept expired auth records')
 * ```
 *
 * Every query in this plugin also filters on `expiresAt`, so records that are
 * still around are ignored long before this runs — skipping the cleanup is a
 * storage problem, never a security one.
 *
 * Collections that are not registered in the Payload config (because the
 * matching feature is disabled, or the slug was overridden) are skipped.
 *
 * @returns how many records were removed per collection.
 */
export async function cleanupExpiredAuthRecords(
  payload: Payload,
  options: AuthCleanupOptions = {},
): Promise<AuthCleanupResult> {
  const now = new Date().toISOString()
  const limit = Math.max(1, Math.floor(options.limit ?? DEFAULT_AUTH_CLEANUP_LIMIT))
  const configured = readConfiguredSlugs(payload)

  const targets: { key: keyof AuthCleanupResult; slug: string }[] = [
    {
      slug:
        options.challengesCollectionSlug ??
        configured.challengesSlug ??
        DEFAULT_CHALLENGES_COLLECTION_SLUG,
      key: 'webauthnChallenges',
    },
    {
      slug:
        options.magicLinkTokensCollectionSlug ??
        configured.magicLinkTokensSlug ??
        DEFAULT_MAGIC_LINK_TOKENS_COLLECTION_SLUG,
      key: 'magicLinkTokens',
    },
    {
      slug:
        options.rateLimitCollectionSlug ??
        configured.rateLimitSlug ??
        DEFAULT_RATE_LIMITS_COLLECTION_SLUG,
      key: 'rateLimits',
    },
  ]

  const removed: AuthCleanupResult = {
    magicLinkTokens: 0,
    rateLimits: 0,
    webauthnChallenges: 0,
  }

  for (const target of targets) {
    if (!isRegistered(payload, target.slug)) {
      continue
    }

    try {
      // Payload's bulk `delete` has no `limit`, so the bound has to be applied
      // here: look up at most `limit` ids first, then delete exactly those.
      const loose = asLoosePayload(payload)
      const expired = await loose.find({
        collection: target.slug,
        depth: 0,
        limit,
        overrideAccess: true,
        sort: 'expiresAt',
        where: { expiresAt: { less_than: now } },
      })

      const ids = expired.docs.slice(0, limit).map((doc) => doc.id)

      if (ids.length === 0) {
        continue
      }

      const result = await loose.delete({
        collection: target.slug,
        overrideAccess: true,
        where: { id: { in: ids } },
      })

      removed[target.key] = result.docs?.length ?? 0
    } catch (error) {
      // One failing collection must not stop the others from being swept.
      payload.logger.error(
        { collection: target.slug, err: error },
        'cleanupExpiredAuthRecords could not delete expired records',
      )
    }
  }

  return removed
}

/**
 * True when the collection exists in this Payload instance. A plugin feature
 * that is disabled (or a slug the app overrode) must not produce an error on
 * every cleanup run.
 */
function isRegistered(payload: Payload, slug: string): boolean {
  const collections = payload.config?.collections

  return Array.isArray(collections) && collections.some((collection) => collection.slug === slug)
}

/**
 * Collection slugs the plugin was configured with, published on
 * `payload.config.custom` by the plugin itself.
 */
function readConfiguredSlugs(payload: Payload): {
  challengesSlug?: string
  magicLinkTokensSlug?: string
  rateLimitSlug?: string
} {
  const custom = (payload.config as { custom?: Record<string, unknown> }).custom
  const entry = custom?.[PLUGIN_CONFIG_KEY]

  return entry && typeof entry === 'object' ?
      (entry as { challengesSlug?: string; magicLinkTokensSlug?: string; rateLimitSlug?: string })
    : {}
}
