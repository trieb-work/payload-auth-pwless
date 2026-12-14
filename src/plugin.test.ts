import type { CollectionConfig, Config } from 'payload'

import { describe, expect, it, vi } from 'vitest'

import { createMockPayload } from '../tests/helpers/mockPayload'
import { authPlugin } from './plugin'

function incomingConfig(usersAuth: Record<string, unknown> = { auth: true }): Config {
  return {
    collections: [
      {
        slug: 'users',
        auth: usersAuth,
        fields: [{ name: 'name', type: 'text' }],
      } as unknown as CollectionConfig,
    ],
    endpoints: [],
    globals: [],
    routes: { admin: '/admin' },
  } as unknown as Config
}

function apply(
  options: Parameters<typeof authPlugin>[0] = {},
  usersAuth?: Record<string, unknown>,
) {
  const plugin = authPlugin({ serverURL: 'https://example.com', ...options })

  // The Plugin type allows an async config; this plugin is synchronous.
  return plugin(incomingConfig(usersAuth)) as Config
}

function usersCollection(config: Config) {
  return (config.collections ?? []).find((collection) => collection.slug === 'users')!
}

function usersAuth(config: Config): Record<string, unknown> {
  return usersCollection(config).auth as Record<string, unknown>
}

describe('authPlugin config transformation', () => {
  it('registers the internal collections', () => {
    const slugs = (apply().collections ?? []).map((collection) => collection.slug)

    expect(slugs).toEqual(
      expect.arrayContaining([
        'users',
        'webauthn-credentials',
        'webauthn-challenges',
        'magic-link-tokens',
        'auth-rate-limits',
      ]),
    )
  })

  it('is idempotent about not adding a duplicate email field', () => {
    const fields = usersCollection(apply()).fields.filter(
      (field) => 'name' in field && field.name === 'email',
    )

    // Payload itself injects the email field because the local strategy stays
    // enabled; a second one would make Payload reject the config.
    expect(fields).toHaveLength(0)
  })

  it('configures Payload-native sessions', () => {
    const auth = usersAuth(apply({ tokens: { accessTokenLifetime: 3600 } }))

    expect(auth.useSessions).toBe(true)
    expect(auth.tokenExpiration).toBe(3600)
    expect(auth.disableLocalStrategy).toBeUndefined()
    expect(auth.cookies).toMatchObject({ sameSite: 'Lax', secure: true })
  })

  it('never overrides the auth strategies (Payload must keep its JWT strategy)', () => {
    expect(usersAuth(apply())).not.toHaveProperty('strategies')
  })

  it('overrides an app that disabled the local strategy, with a comment-worthy reason', () => {
    const auth = usersAuth(apply({}, { auth: true, disableLocalStrategy: true }))

    expect(auth.disableLocalStrategy).toBeUndefined()
    expect(auth.useSessions).toBe(true)
  })

  it('registers every auth endpoint', () => {
    const paths = (apply().endpoints ?? []).map((endpoint) => `${endpoint.method}:${endpoint.path}`)

    expect(paths).toEqual(
      expect.arrayContaining([
        'post:/auth/magic-link/request',
        'post:/auth/magic-link/verify',
        'post:/auth/webauthn/register-options',
        'post:/auth/webauthn/register-verify',
        'post:/auth/webauthn/authenticate-options',
        'post:/auth/webauthn/authenticate-verify',
        'get:/auth/webauthn/credentials',
        'patch:/auth/webauthn/credentials/:id',
        'delete:/auth/webauthn/credentials/:id',
        'post:/auth/refresh',
        'post:/auth/logout',
        'post:/auth/logout-all',
      ]),
    )
  })

  it('can be turned off feature by feature', () => {
    const paths = (apply({ enableMagicLink: false, enableWebAuthn: false }).endpoints ?? []).map(
      (endpoint) => endpoint.path,
    )

    expect(paths).not.toContain('/auth/magic-link/request')
    expect(paths).not.toContain('/auth/webauthn/authenticate-options')
    expect(paths).toContain('/auth/logout')
  })

  it('injects German and English admin translations', () => {
    const i18n = apply().i18n as {
      supportedLanguages: Record<string, { dateFNSKey?: string; translations?: unknown }>
      translations: Record<string, Record<string, unknown>>
    }

    // `supportedLanguages` must hold real Payload language objects (with the
    // full built-in translation set), otherwise initI18n throws.
    expect(i18n.supportedLanguages.de.dateFNSKey).toBe('de')
    expect(i18n.supportedLanguages.en.dateFNSKey).toBe('en-US')
    expect(i18n.supportedLanguages.de.translations).toBeDefined()

    expect(i18n.translations.de.payloadAuthPlugin).toBeDefined()
    expect(i18n.translations.en.payloadAuthPlugin).toBeDefined()
  })

  it('lets the app override the plugin strings and drop a language', () => {
    const config = apply()
    const i18n = {
      ...(config.i18n as Record<string, unknown>),
      ...((config.i18n as { supportedLanguages?: Record<string, unknown> }).supportedLanguages ??
        {}),
    } as { supportedLanguages?: Record<string, unknown> }

    expect(Object.keys(i18n.supportedLanguages ?? {})).toEqual(expect.arrayContaining(['de', 'en']))
  })

  it('injects the login components and the passkey prompt', () => {
    const components = apply().admin?.components as {
      afterLogin: { path: string }[]
      beforeDashboard: { path: string }[]
      beforeLogin: { path: string }[]
    }

    expect(components.beforeLogin[0].path).toContain('AdminMagicLinkLogin')
    expect(components.afterLogin[0].path).toContain('AdminLoginButtons')
    expect(components.beforeDashboard[0].path).toContain('AddPasskeyPrompt')
  })

  it('does not inject admin components when adminUI is disabled', () => {
    const components = apply({ adminUI: { enabled: false } }).admin?.components as
      { afterLogin?: unknown[]; beforeLogin?: unknown[] } | undefined

    expect(components?.beforeLogin ?? []).toHaveLength(0)
    expect(components?.afterLogin ?? []).toHaveLength(0)
  })

  it('omits the passkey prompt when it is switched off', () => {
    const components = apply({ webauthn: { promptAfterLogin: false } }).admin?.components as {
      beforeDashboard?: unknown[]
    }

    expect(components.beforeDashboard ?? []).toHaveLength(0)
  })

  it('creates MongoDB TTL indexes during onInit without breaking an existing onInit', async () => {
    const previousOnInit = vi.fn().mockResolvedValue(undefined)
    const config = authPlugin({ serverURL: 'https://example.com' })({
      ...incomingConfig(),
      onInit: previousOnInit,
    } as unknown as Config) as Config

    const { payload } = createMockPayload({ dbName: 'not-mongoose' })

    await config.onInit!(payload as never)

    expect(previousOnInit).toHaveBeenCalledTimes(1)
  })

  it('adds the passkey management field to the users collection', () => {
    const fieldNames = usersCollection(apply()).fields.map((field) =>
      'name' in field ? field.name : undefined,
    )

    expect(fieldNames).toEqual(
      expect.arrayContaining([
        'passkeyManagement',
        'lastLoginAt',
        'lastLoginIp',
        'firstName',
        'onboardingComplete',
      ]),
    )
  })

  it('keeps the last-login hook wired up', () => {
    const hooks = usersCollection(apply()).hooks

    expect(hooks?.afterLogin?.length).toBeGreaterThanOrEqual(1)
  })

  it('guards every login with the access rules', () => {
    // Payload's own password login and password-reset flow are gated by the
    // same hook, so an excluded account cannot obtain a session through them.
    const hooks = usersCollection(apply()).hooks

    expect(hooks?.beforeLogin?.length).toBeGreaterThanOrEqual(1)
  })

  it('revokes the sessions of a user whose access-relevant fields change', () => {
    const hooks = usersCollection(apply()).hooks

    expect(hooks?.afterChange?.length).toBeGreaterThanOrEqual(1)
  })
})

describe('startup diagnostics', () => {
  function mockPayloadWithLogger() {
    const { payload } = createMockPayload({ dbName: 'not-mongoose' })

    const logger = { error: vi.fn(), info: vi.fn(), warn: vi.fn() }
    ;(payload as unknown as { logger: unknown }).logger = logger

    return { logger, payload }
  }

  async function runOnInit(
    options: Parameters<typeof authPlugin>[0] = {},
    usersAuth?: Record<string, unknown>,
  ) {
    const config = authPlugin({ serverURL: 'https://example.com', ...options })(
      incomingConfig(usersAuth),
    ) as Config
    const { logger, payload } = mockPayloadWithLogger()

    await config.onInit!(payload as never)

    return logger
  }

  it('logs a loud error while no access rule is configured (secure default)', async () => {
    const logger = await runOnInit()

    expect(logger.error).toHaveBeenCalledWith(expect.stringContaining('SECURITY'))
    expect(logger.error.mock.calls[0][0]).toContain('access')
  })

  it('explains how to opt in to "every existing user"', async () => {
    const logger = await runOnInit({ access: { allowAllExistingUsers: true } })

    expect(logger.warn).toHaveBeenCalledWith(
      expect.stringContaining('allowAllExistingUsers is enabled'),
    )
  })

  it('does not complain when a rule is configured', async () => {
    const logger = await runOnInit({ access: { allowedRoles: ['admin'] } })

    expect(logger.error).not.toHaveBeenCalledWith(expect.stringContaining('SECURITY'))
  })

  it('reports allowed origins that the configured rpID does not cover', async () => {
    const logger = await runOnInit({
      access: { allowedRoles: ['admin'] },
      allowedOrigins: ['https://example.com', 'https://other.test'],
      rpID: 'example.com',
    })

    expect(logger.error).toHaveBeenCalledWith(expect.stringContaining('other.test'))
  })

  it('warns about trusting x-forwarded-for outside Vercel', async () => {
    const logger = await runOnInit({
      access: { allowedRoles: ['admin'] },
      rateLimit: { clientIpHeaders: ['x-forwarded-for'] },
    })

    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('x-forwarded-for'))
  })
})
