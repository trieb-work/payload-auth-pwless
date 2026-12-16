import type { CollectionConfig } from 'payload'

import { asCollectionSlug } from '../utilities/collectionSlug.js'

/**
 * Single-use magic link tokens.
 *
 * Only the SHA-256 hash of the token is stored: a database dump, backup or
 * replica must never hand out a working login link. The raw token only exists
 * inside the emailed URL and is hashed again on verification.
 *
 * Single-use enforcement no longer depends on the session document (which is
 * what made v0.2.0 links reusable after a logout): `consumedAt` is set
 * atomically, and `expiresAt` bounds the validity independently.
 */
export function buildMagicLinkTokensCollection(args: {
  magicLinkTokensSlug: string
  usersSlug: string
}): CollectionConfig {
  const { magicLinkTokensSlug, usersSlug } = args

  return {
    slug: magicLinkTokensSlug,
    access: {
      create: () => false,
      delete: () => false,
      read: () => false,
      update: () => false,
    },
    admin: {
      description: 'Hashed, single-use magic link tokens (internal)',
      hidden: true,
    },
    fields: [
      {
        name: 'tokenHash',
        type: 'text',
        index: true,
        required: true,
        unique: true,
      },
      {
        name: 'user',
        type: 'relationship',
        index: true,
        relationTo: asCollectionSlug(usersSlug),
        required: true,
      },
      {
        name: 'email',
        type: 'email',
        index: true,
        required: true,
      },
      {
        name: 'applicationContext',
        type: 'text',
      },
      {
        name: 'expiresAt',
        type: 'date',
        required: true,
      },
      {
        name: 'consumedAt',
        type: 'date',
      },
    ],
    timestamps: true,
  }
}
