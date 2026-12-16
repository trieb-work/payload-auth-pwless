import type { CollectionConfig } from 'payload'

import { describe, expect, it } from 'vitest'

import { buildAuthRateLimitsCollection } from './AuthRateLimits.js'
import { buildMagicLinkTokensCollection } from './MagicLinkTokens.js'
import { buildWebAuthnChallengesCollection } from './WebAuthnChallenges.js'
import { buildWebAuthnCredentialsCollection } from './WebAuthnCredentials.js'

const collections: { config: CollectionConfig; name: string }[] = [
  {
    name: 'rate limits',
    config: buildAuthRateLimitsCollection({ rateLimitSlug: 'auth-rate-limits' }),
  },
  {
    name: 'magic link tokens',
    config: buildMagicLinkTokensCollection({
      magicLinkTokensSlug: 'magic-link-tokens',
      usersSlug: 'users',
    }),
  },
  {
    name: 'challenges',
    config: buildWebAuthnChallengesCollection({
      challengesSlug: 'webauthn-challenges',
      usersSlug: 'users',
    }),
  },
  {
    name: 'credentials',
    config: buildWebAuthnCredentialsCollection({
      usersSlug: 'users',
      webauthnSlug: 'webauthn-credentials',
    }),
  },
]

const deny = { delete: false, read: false, update: false }

describe('internal collections are closed to the generic API', () => {
  for (const { name, config } of collections) {
    describe(name, () => {
      it('hides the collection from the admin panel', () => {
        expect(config.admin?.hidden).toBe(true)
      })

      it('denies create/read/update/delete over REST', () => {
        expect(config.access?.create?.({ req: { user: null } } as never)).toBe(false)
        expect(config.access?.create?.({ req: { user: { id: 'user-1' } } } as never)).toBe(false)

        for (const operation of Object.keys(deny) as ('delete' | 'read' | 'update')[]) {
          const accessFn = config.access?.[operation]
          expect(accessFn?.({ req: { user: null } } as never)).toBe(false)
          // Even an authenticated user (or an admin) has no business here.
          expect(accessFn?.({ req: { user: { id: 'user-1', role: 'admin' } } } as never)).toBe(
            false,
          )
        }
      })
    })
  }
})

describe('webauthn-credentials field protection', () => {
  const config = buildWebAuthnCredentialsCollection({
    usersSlug: 'users',
    webauthnSlug: 'webauthn-credentials',
  })

  function field(name: string) {
    return config.fields.find((entry) => 'name' in entry && entry.name === name) as
      | {
          access?: { create?: (args: unknown) => boolean; update?: (args: unknown) => boolean }
        }
      | undefined
  }

  it('locks the credential owner, id and public key against REST writes', () => {
    for (const name of [
      'user',
      'credentialID',
      'publicKey',
      'transports',
      'deviceType',
      'backedUp',
    ]) {
      const access = field(name)?.access
      expect(access?.create?.({}), `${name} create`).toBe(false)
      expect(access?.update?.({}), `${name} update`).toBe(false)
    }
  })

  it('keeps the user-assigned label writable (rename)', () => {
    expect(field('deviceName')?.access?.update).toBeUndefined()
  })
})
