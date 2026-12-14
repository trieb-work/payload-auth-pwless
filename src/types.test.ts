import { describe, expect, it } from 'vitest'

import {
  DEFAULT_ACCESS_TOKEN_LIFETIME,
  DEFAULT_CHALLENGES_COLLECTION_SLUG,
  DEFAULT_MAGIC_LINK_TOKENS_COLLECTION_SLUG,
  DEFAULT_MAGIC_LINK_VALIDITY,
  DEFAULT_MAX_PASSKEYS_PER_USER,
  DEFAULT_RATE_LIMITS,
  DEFAULT_RATE_LIMITS_COLLECTION_SLUG,
  DEFAULT_WEBAUTHN_COLLECTION_SLUG,
  resolveConfiguredOAuthProviders,
  resolveOptions,
} from './types'

describe('defaults', () => {
  it("matches Payload's own token lifetime so sessions behave identically", () => {
    expect(DEFAULT_ACCESS_TOKEN_LIFETIME).toBe(7200)
  })

  it('keeps the magic link valid for 15 minutes', () => {
    expect(DEFAULT_MAGIC_LINK_VALIDITY).toBe(15 * 60)
  })

  it('uses unambiguous collection slugs', () => {
    expect(DEFAULT_WEBAUTHN_COLLECTION_SLUG).toBe('webauthn-credentials')
    expect(DEFAULT_CHALLENGES_COLLECTION_SLUG).toBe('webauthn-challenges')
    expect(DEFAULT_MAGIC_LINK_TOKENS_COLLECTION_SLUG).toBe('magic-link-tokens')
    expect(DEFAULT_RATE_LIMITS_COLLECTION_SLUG).toBe('auth-rate-limits')
  })
})

describe('resolveOptions', () => {
  it('is secure by default', () => {
    const options = resolveOptions({ serverURL: 'https://example.com' })

    // Registration is never open unless the app asks for it.
    expect(options.magicLink.autoCreateUsers).toBe(false)
    expect(options.oauth.autoCreateUsers).toBe(false)
    // OAuth is the easiest way to get unprovisioned accounts.
    expect(options.enableOAuth).toBe(false)
    // Passkeys must be a second factor, not just "something you have".
    expect(options.webauthn.userVerification).toBe('required')
    expect(options.webauthn.maxPerUser).toBe(DEFAULT_MAX_PASSKEYS_PER_USER)
    expect(options.webauthn.promptAfterLogin).toBe(true)
    expect(options.rateLimit.enabled).toBe(true)
    expect(options.access).toEqual({
      allowedDomains: [],
      allowedRoles: [],
      roleField: 'role',
    })
  })

  it('derives cookie security from the server URL, not NODE_ENV', () => {
    expect(resolveOptions({ serverURL: 'https://example.com' }).cookieSecure).toBe(true)
    expect(resolveOptions({ serverURL: 'http://localhost:3007' }).cookieSecure).toBe(false)
    expect(
      resolveOptions({ cookies: { secure: true }, serverURL: 'http://localhost:3007' })
        .cookieSecure,
    ).toBe(true)
  })

  it('derives the relying party id from the server URL', () => {
    expect(resolveOptions({ serverURL: 'https://www.example.com' }).rpID).toBe('www.example.com')
    expect(resolveOptions({ rpID: 'example.com', serverURL: 'https://www.example.com' }).rpID).toBe(
      'example.com',
    )
  })

  it('applies the documented rate limit defaults', () => {
    const { rateLimit } = resolveOptions({ serverURL: 'https://example.com' })

    expect(rateLimit.magicLinkRequestPerEmail).toEqual(DEFAULT_RATE_LIMITS.magicLinkRequestPerEmail)
    expect(rateLimit.magicLinkRequestPerIp).toEqual(DEFAULT_RATE_LIMITS.magicLinkRequestPerIp)
    expect(rateLimit.passkeyOptionsPerIp).toEqual(DEFAULT_RATE_LIMITS.passkeyOptionsPerIp)
  })

  it('honours explicit configuration', () => {
    const options = resolveOptions({
      access: {
        allowedDomains: ['example.com'],
        allowedRoles: ['admin'],
        roleField: 'accessLevel',
      },
      enableOAuth: true,
      magicLink: { autoCreateUsers: true },
      rateLimit: { enabled: false, magicLinkRequestPerEmail: { max: 1, windowSeconds: 60 } },
      serverURL: 'https://example.com',
      tokens: { accessTokenLifetime: 90 * 24 * 60 * 60, magicLinkValidity: 600 },
      webauthn: { maxPerUser: 5, promptAfterLogin: false, promptReminderDays: 7 },
    })

    expect(options.access.allowedRoles).toEqual(['admin'])
    expect(options.access.roleField).toBe('accessLevel')
    expect(options.enableOAuth).toBe(true)
    expect(options.magicLink.autoCreateUsers).toBe(true)
    expect(options.rateLimit.enabled).toBe(false)
    expect(options.rateLimit.magicLinkRequestPerEmail).toEqual({ max: 1, windowSeconds: 60 })
    expect(options.tokens.accessTokenLifetime).toBe(90 * 24 * 60 * 60)
    expect(options.tokens.magicLinkValidity).toBe(600)
    expect(options.webauthn.maxPerUser).toBe(5)
    expect(options.webauthn.promptReminderDays).toBe(7)
  })

  it('resolves OAuth providers from an explicit allowlist only', () => {
    const options = resolveOptions({
      adminUI: { oauthProviders: ['google'] },
      enableOAuth: true,
      serverURL: 'https://example.com',
    })

    expect(options.adminUI.oauthProviders).toEqual(['google'])
  })
})

describe('resolveConfiguredOAuthProviders', () => {
  it('returns nothing when no credentials are configured', () => {
    const previousGoogle = process.env.GOOGLE_OAUTH_CLIENT_ID
    const previousGoogleSecret = process.env.GOOGLE_OAUTH_CLIENT_SECRET
    delete process.env.GOOGLE_OAUTH_CLIENT_ID
    delete process.env.GOOGLE_OAUTH_CLIENT_SECRET

    try {
      expect(resolveConfiguredOAuthProviders({})).toEqual([])
    } finally {
      if (previousGoogle) {
        process.env.GOOGLE_OAUTH_CLIENT_ID = previousGoogle
      }
      if (previousGoogleSecret) {
        process.env.GOOGLE_OAUTH_CLIENT_SECRET = previousGoogleSecret
      }
    }
  })

  it('detects credentials from plugin options', () => {
    expect(
      resolveConfiguredOAuthProviders({
        providers: { google: { clientId: 'id', clientSecret: 'secret' } },
      }),
    ).toEqual(['google'])
  })
})
