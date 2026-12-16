import type { CollectionConfig } from 'payload'

import { asCollectionSlug } from '../utilities/collectionSlug.js'

/**
 * Server-side WebAuthn challenges.
 *
 * Challenges are created and consumed exclusively by the plugin's WebAuthn
 * endpoints. Keeping them in a collection (instead of inside a signed token)
 * is what makes them single-use: `consumedAt` is set through a conditional,
 * atomic update, so a replayed registration or authentication response fails.
 *
 * A MongoDB TTL index on `expiresAt` (created by `ensureTtlIndexes`) removes
 * expired documents; queries additionally filter on `expiresAt` so a delayed
 * sweep can never resurrect an expired challenge.
 */
export function buildWebAuthnChallengesCollection(args: {
  challengesSlug: string
  usersSlug: string
}): CollectionConfig {
  const { challengesSlug, usersSlug } = args

  return {
    slug: challengesSlug,
    access: {
      create: () => false,
      delete: () => false,
      read: () => false,
      update: () => false,
    },
    admin: {
      description: 'Short-lived WebAuthn challenges (internal)',
      hidden: true,
    },
    fields: [
      {
        name: 'challenge',
        type: 'text',
        index: true,
        required: true,
      },
      {
        name: 'type',
        type: 'select',
        options: [
          { label: 'Registration', value: 'registration' },
          { label: 'Authentication', value: 'authentication' },
        ],
        required: true,
      },
      {
        name: 'user',
        type: 'relationship',
        index: true,
        relationTo: asCollectionSlug(usersSlug),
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
