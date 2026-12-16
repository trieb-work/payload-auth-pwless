import type { CollectionConfig } from 'payload'

/**
 * Fixed-window rate limit counters, one document per action + subject +
 * window.
 *
 * This replaces v0.2.0's in-memory `Map`. On serverless every instance would
 * have its own map (so the limit only applied per warm instance), and the map
 * key included the full request URL, so appending `?x=<random>` produced a
 * fresh counter on every request.
 *
 * A MongoDB TTL index on `expiresAt` (see `ensureTtlIndexes`) removes stale
 * windows; the counters are hashed so email addresses are not stored verbatim.
 */
export function buildAuthRateLimitsCollection(args: { rateLimitSlug: string }): CollectionConfig {
  const { rateLimitSlug } = args

  return {
    slug: rateLimitSlug,
    access: {
      create: () => false,
      delete: () => false,
      read: () => false,
      update: () => false,
    },
    admin: {
      description: 'Database-backed rate limit counters (internal)',
      hidden: true,
    },
    fields: [
      {
        name: 'key',
        type: 'text',
        index: true,
        required: true,
        unique: true,
      },
      {
        name: 'count',
        type: 'number',
        defaultValue: 0,
        min: 0,
        required: true,
      },
      {
        name: 'expiresAt',
        type: 'date',
        required: true,
      },
    ],
    timestamps: true,
  }
}
