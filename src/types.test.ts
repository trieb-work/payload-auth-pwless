import { afterEach, beforeEach, describe, expect, it } from 'vitest'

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
  resolveMicrosoftCredentials,
  resolveOptions,
} from './types.js'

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
      allowAllExistingUsers: false,
      allowedDomains: [],
      allowedRoles: [],
      isAllowed: undefined,
      resolveRoles: undefined,
      revokeSessionsOnAccessChange: true,
      revokeSessionsOnFields: [],
      roleDocumentKeys: ['slug', 'id'],
      roleFields: ['role'],
    })
    // No access rule configured means deny — the operator has to opt in.
    expect(options.accountLockout.blockPasswordlessLogins).toBe(false)
    expect(options.webauthn.registrationMaxSessionAgeSeconds).toBe(600)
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
    const derived = resolveOptions({ serverURL: 'https://www.example.com' })

    expect(derived.rpID).toBe('www.example.com')
    // Only a *configured* rpID wins over the request host.
    expect(derived.rpIDExplicit).toBe(false)

    const configured = resolveOptions({
      rpID: 'example.com',
      serverURL: 'https://www.example.com',
    })

    expect(configured.rpID).toBe('example.com')
    expect(configured.rpIDExplicit).toBe(true)
  })

  it('reads the relationship role keys an app configured, not a guessed list', () => {
    // The default is deliberately short: only the documented `slug` plus the
    // document id.
    expect(resolveOptions({ serverURL: 'https://example.com' }).access.roleDocumentKeys).toEqual([
      'slug',
      'id',
    ])

    expect(
      resolveOptions({
        access: { roleDocumentKeys: ['name'] },
        serverURL: 'https://example.com',
      }).access.roleDocumentKeys,
    ).toEqual(['name'])
  })

  it('normalises allowed origins so a trailing slash cannot defeat the allowlist', () => {
    expect(
      resolveOptions({
        allowedOrigins: ['https://example.com/', 'https://example.com'],
        serverURL: 'https://example.com',
      }).allowedOrigins,
    ).toEqual(['https://example.com'])
  })

  it('fails closed when no production serverURL is configured', () => {
    const previous = process.env.NEXT_PUBLIC_SERVER_URL
    const previousEnv = process.env.NODE_ENV
    delete process.env.NEXT_PUBLIC_SERVER_URL

    try {
      // @ts-expect-error NODE_ENV is writable at runtime
      process.env.NODE_ENV = 'production'

      expect(() => resolveOptions({})).toThrow(/serverURL/)
      // An explicit value is fine, and so is the env var.
      expect(resolveOptions({ serverURL: 'https://example.com' }).serverURL).toBe(
        'https://example.com',
      )

      process.env.NEXT_PUBLIC_SERVER_URL = 'https://from-env.example.com'
      expect(resolveOptions({}).serverURL).toBe('https://from-env.example.com')
    } finally {
      // @ts-expect-error restore the test environment
      process.env.NODE_ENV = previousEnv
      if (previous === undefined) {
        delete process.env.NEXT_PUBLIC_SERVER_URL
      } else {
        process.env.NEXT_PUBLIC_SERVER_URL = previous
      }
    }
  })

  it('never sniffs the hosting platform for the client IP headers', () => {
    const previous = process.env.VERCEL

    try {
      process.env.VERCEL = '1'
      const resolved = resolveOptions({ serverURL: 'https://example.com' }).rateLimit

      // The default is the same everywhere; platform specifics are explicit
      // configuration (see the README examples).
      expect(resolved.clientIpHeaders).toEqual(['x-forwarded-for'])
      expect(resolved.clientIpHeadersExplicit).toBe(false)
    } finally {
      if (previous === undefined) {
        delete process.env.VERCEL
      } else {
        process.env.VERCEL = previous
      }
    }
  })

  it('records whether the client IP headers were configured explicitly', () => {
    const explicit = resolveOptions({
      rateLimit: { clientIpHeaders: ['x-vercel-forwarded-for'] },
      serverURL: 'https://example.com',
    }).rateLimit

    expect(explicit.clientIpHeaders).toEqual(['x-vercel-forwarded-for'])
    expect(explicit.clientIpHeadersExplicit).toBe(true)
  })

  it('keeps password login, OAuth email linking and the reset limits secure by default', () => {
    const resolved = resolveOptions({ serverURL: 'https://example.com' })

    expect(resolved.passwordLogin).toEqual({ enabled: false })
    expect(resolved.oauth.linkByEmail).toBe(false)
    expect(resolved.rateLimit.passwordResetPerEmail).toEqual(
      DEFAULT_RATE_LIMITS.passwordResetPerEmail,
    )
    expect(resolved.rateLimit.passwordResetPerIp).toEqual(DEFAULT_RATE_LIMITS.passwordResetPerIp)
    expect(resolved.apiRoute).toBe('/api')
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
        roleFields: ['accessLevel'],
      },
      enableOAuth: true,
      magicLink: { autoCreateUsers: true },
      rateLimit: { enabled: false, magicLinkRequestPerEmail: { max: 1, windowSeconds: 60 } },
      serverURL: 'https://example.com',
      tokens: { accessTokenLifetime: 90 * 24 * 60 * 60, magicLinkValidity: 600 },
      webauthn: { maxPerUser: 5, promptAfterLogin: false, promptReminderDays: 7 },
    })

    expect(options.access.allowedRoles).toEqual(['admin'])
    expect(options.access.roleFields).toEqual(['accessLevel'])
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

describe('Microsoft provider configuration', () => {
  const TENANT = '11111111-2222-3333-4444-555555555555'
  const keys = [
    'MICROSOFT_OAUTH_CLIENT_ID',
    'MICROSOFT_OAUTH_CLIENT_SECRET',
    'MICROSOFT_OAUTH_TENANT_ID',
  ] as const
  const previous: Record<string, string | undefined> = {}

  beforeEach(() => {
    for (const key of keys) {
      previous[key] = process.env[key]
      delete process.env[key]
    }
  })

  afterEach(() => {
    for (const key of keys) {
      if (previous[key] === undefined) {
        delete process.env[key]
      } else {
        process.env[key] = previous[key]
      }
    }
  })

  it('is not configured without client credentials', () => {
    expect(resolveMicrosoftCredentials({})).toBeNull()
    expect(resolveConfiguredOAuthProviders({})).not.toContain('microsoft')
  })

  it('resolves credentials from plugin options', () => {
    expect(
      resolveMicrosoftCredentials({
        providers: { microsoft: { clientId: 'id', clientSecret: 'secret', tenantId: TENANT } },
      }),
    ).toMatchObject({ clientId: 'id', clientSecret: 'secret', tenantId: TENANT })
  })

  it('falls back to the MICROSOFT_OAUTH_* env vars', () => {
    process.env.MICROSOFT_OAUTH_CLIENT_ID = 'env-id'
    process.env.MICROSOFT_OAUTH_CLIENT_SECRET = 'env-secret'
    process.env.MICROSOFT_OAUTH_TENANT_ID = 'example.onmicrosoft.com'

    expect(resolveMicrosoftCredentials(undefined)).toMatchObject({
      clientId: 'env-id',
      clientSecret: 'env-secret',
      tenantId: 'example.onmicrosoft.com',
    })
    expect(resolveConfiguredOAuthProviders(undefined)).toContain('microsoft')
  })

  it.each(['common', 'organizations', 'consumers', 'Common'])(
    'rejects the multi-tenant alias %s',
    (tenantId) => {
      expect(() =>
        resolveMicrosoftCredentials({
          providers: { microsoft: { clientId: 'id', clientSecret: 'secret', tenantId } },
        }),
      ).toThrow(/not allowed/)
    },
  )

  it('rejects a missing or malformed tenant', () => {
    const base = { clientId: 'id', clientSecret: 'secret' }
    expect(() => resolveMicrosoftCredentials({ providers: { microsoft: base } })).toThrow(/tenant/)
    for (const tenantId of ['not a tenant', 'evil.com/../x', 'a?b=c', 'localhost']) {
      expect(() =>
        resolveMicrosoftCredentials({ providers: { microsoft: { ...base, tenantId } } }),
      ).toThrow()
    }
  })

  it('fails resolveOptions at startup for an unsafe tenant when OAuth is enabled', () => {
    expect(() =>
      resolveOptions({
        enableOAuth: true,
        oauth: {
          providers: {
            microsoft: { clientId: 'id', clientSecret: 'secret', tenantId: 'common' },
          },
        },
        serverURL: 'https://example.com',
      }),
    ).toThrow(/not allowed/)
  })

  it('shows the Microsoft button by default only when configured, and honours adminUI.oauthProviders', () => {
    const oauth = {
      providers: { microsoft: { clientId: 'id', clientSecret: 'secret', tenantId: TENANT } },
    }

    expect(
      resolveOptions({ enableOAuth: true, oauth, serverURL: 'https://example.com' }).adminUI
        .oauthProviders,
    ).toEqual(['microsoft'])
    expect(
      resolveOptions({
        adminUI: { oauthProviders: [] },
        enableOAuth: true,
        oauth,
        serverURL: 'https://example.com',
      }).adminUI.oauthProviders,
    ).toEqual([])
  })
})
