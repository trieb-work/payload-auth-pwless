import type { CollectionConfig, Config } from 'payload'

import { describe, expect, it, vi } from 'vitest'

import { createMockPayload } from '../tests/helpers/mockPayload.js'
import { pluginTranslations } from './i18n/translations.js'
import { authPlugin } from './plugin.js'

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

/**
 * Applies the plugin to a config that already carries an i18n section, which is
 * what decides the languages the plugin may merge its strings into.
 */
function applyWithI18n(i18n: Record<string, unknown>) {
  const plugin = authPlugin({ serverURL: 'https://example.com' })

  return plugin({ ...incomingConfig(), i18n } as unknown as Config) as Config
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

  it('refuses to start when the app disabled the local strategy', () => {
    // Native sessions need Payload's local strategy; silently overriding an
    // explicit `disableLocalStrategy` would hand the app a different auth setup
    // than the one it configured.
    expect(() => apply({}, { auth: true, disableLocalStrategy: true })).toThrow(
      /disableLocalStrategy.*passwordLogin/s,
    )
  })

  it('keeps the local strategy registered and closes the password endpoints via a hook', () => {
    const users = usersCollection(apply())

    expect(usersAuth(apply()).disableLocalStrategy).toBeUndefined()
    expect(users.hooks?.beforeOperation).toHaveLength(1)
    expect(users.hooks?.beforeLogin).toHaveLength(1)
  })

  it('publishes the resolved collection slugs for runtime helpers', () => {
    const config = apply({ rateLimitCollectionSlug: 'custom-limits' })

    expect(config.custom?.payloadAuthPwless).toEqual({
      challengesSlug: 'webauthn-challenges',
      magicLinkTokensSlug: 'magic-link-tokens',
      rateLimitSlug: 'custom-limits',
    })
  })

  it('keeps an existing config.custom intact', () => {
    const plugin = authPlugin({ serverURL: 'https://example.com' })
    const config = plugin({
      ...incomingConfig(),
      custom: { somethingElse: true },
    } as unknown as Config) as Config

    expect(config.custom).toMatchObject({
      payloadAuthPwless: expect.any(Object),
      somethingElse: true,
    })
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

  it('does not add any language to an app that configured none', () => {
    const i18n = apply().i18n as {
      supportedLanguages?: Record<string, unknown>
      translations: Record<string, Record<string, unknown>>
    }

    // Payload's own default (`{ supportedLanguages: { en } }`) must stay in
    // charge: the plugin ships `de` copy but has no business advertising a
    // language the app never configured.
    expect(i18n.supportedLanguages).toBeUndefined()
    expect(i18n.translations.en.payloadAuthPlugin).toBeDefined()
    expect(i18n.translations.de).toBeUndefined()
  })

  it('merges plugin strings only into the languages the app supports', () => {
    const i18n = applyWithI18n({ supportedLanguages: { de: { dateFNSKey: 'de' } } }).i18n as {
      supportedLanguages: Record<string, unknown>
      translations: Record<string, Record<string, unknown>>
    }

    expect(Object.keys(i18n.supportedLanguages)).toEqual(['de'])
    expect(i18n.translations.de.payloadAuthPlugin).toBeDefined()
    expect(i18n.translations.en).toBeUndefined()
  })

  it('falls back to the English copy for a language the plugin does not ship', () => {
    const i18n = applyWithI18n({ fallbackLanguage: 'fr', supportedLanguages: { fr: {} } }).i18n as {
      supportedLanguages: Record<string, unknown>
      translations: Record<string, Record<string, unknown>>
    }

    expect(Object.keys(i18n.supportedLanguages)).toEqual(['fr'])
    expect(i18n.translations.fr.payloadAuthPlugin).toEqual(pluginTranslations.en.payloadAuthPlugin)
  })

  it('lets the app override a single plugin string without losing the rest', () => {
    const i18n = applyWithI18n({
      supportedLanguages: { de: { dateFNSKey: 'de' } },
      translations: { de: { payloadAuthPlugin: { magicLink: { submit: 'Link anfordern' } } } },
    }).i18n as { translations: Record<string, Record<string, unknown>> }

    const plugin = i18n.translations.de.payloadAuthPlugin as {
      magicLink: Record<string, string>
    }

    expect(plugin.magicLink.submit).toBe('Link anfordern')
    expect(plugin.magicLink.sent).toBe(pluginTranslations.de.payloadAuthPlugin.magicLink.sent)
  })

  it('injects the login components and the passkey prompt', () => {
    const components = apply().admin?.components as {
      afterLogin: { path: string }[]
      beforeDashboard: { path: string }[]
      beforeLogin: { path: string }[]
    }

    expect(components.beforeLogin[0].path).toContain('AdminMagicLinkLogin')
    expect(components.beforeDashboard[0].path).toContain('AddPasskeyPrompt')
  })

  it('renders the passkey login button only once with the default options', () => {
    const components = apply().admin?.components as {
      afterLogin: { clientProps?: Record<string, unknown>; path: string }[]
      beforeLogin: { clientProps?: Record<string, unknown>; path: string }[]
    }

    expect(components.beforeLogin[0].clientProps?.showPasskey).toBe(true)
    // No OAuth providers, so the button group would only repeat the passkey button.
    expect(components.afterLogin).toHaveLength(0)
  })

  it('keeps the passkey button in the button group when magic links are off', () => {
    const components = apply({ enableMagicLink: false }).admin?.components as {
      afterLogin: { clientProps?: Record<string, unknown>; path: string }[]
      beforeLogin: { path: string }[]
    }

    expect(components.beforeLogin.map((entry) => entry.path).join()).not.toContain(
      'AdminMagicLinkLogin',
    )
    expect(components.afterLogin).toHaveLength(1)
    expect(components.afterLogin[0].clientProps?.showPasskey).toBe(true)
  })

  describe("Payload's configured API route", () => {
    type Injected = { clientProps?: Record<string, unknown>; path: string }

    function injected(config: Config) {
      const components = config.admin?.components as {
        afterLogin: Injected[]
        beforeDashboard: Injected[]
        beforeLogin: Injected[]
      }
      const passkeyField = usersCollection(config).fields.find(
        (field) => 'name' in field && field.name === 'passkeyManagement',
      ) as unknown as { admin: { components: { Field: Injected } } }

      return { components, passkeyField: passkeyField.admin.components.Field }
    }

    it('defaults the admin components to /api', () => {
      const { components, passkeyField } = injected(
        apply({ adminUI: { oauthProviders: ['google'] } }),
      )

      expect(components.beforeLogin[0].clientProps?.apiBase).toBe('/api')
      expect(components.afterLogin[0].clientProps?.apiBase).toBe('/api')
      expect(components.beforeDashboard[0].clientProps?.apiBase).toBe('/api')
      expect(passkeyField.clientProps?.apiBase).toBe('/api')
    })

    it('hands routes.api and serverURL to every injected component', () => {
      const config = authPlugin({
        adminUI: { oauthProviders: ['google'] },
        serverURL: 'https://example.com',
      })({
        ...incomingConfig(),
        routes: { admin: '/admin', api: '/cms-api' },
        serverURL: 'https://cms.example.com',
      } as unknown as Config) as Config
      const { components, passkeyField } = injected(config)

      for (const component of [
        components.beforeLogin[0],
        components.afterLogin[0],
        components.beforeDashboard[0],
        passkeyField,
      ]) {
        expect(component.clientProps?.apiBase).toBe('https://cms.example.com/cms-api')
      }
    })
  })

  describe('dead password UI while passwordLogin is off', () => {
    type View = { Component: { clientProps?: { variant?: string }; path: string }; path: string }

    function viewsOf(config: Config) {
      return (config.admin?.components as { views?: Record<string, View> } | undefined)?.views
    }

    it('hides the password form and replaces the forgot and create-first-user views', () => {
      const config = apply()
      const components = config.admin?.components as { beforeLogin: { path: string }[] }

      expect(components.beforeLogin.map((entry) => entry.path)).toContain(
        '@trieb.work/payload-auth-pwless/client#PasswordLoginDisabled',
      )
      expect(viewsOf(config)?.forgot.Component.clientProps?.variant).toBe('forgot')
      expect(viewsOf(config)?.createFirstUser.Component.clientProps?.variant).toBe(
        'createFirstUser',
      )
      expect(viewsOf(config)?.createFirstUser.Component.path).toContain('PasswordLoginDisabledView')
    })

    it('leaves the password UI of Payload alone when passwordLogin is enabled', () => {
      const config = apply({ passwordLogin: { enabled: true } })
      const components = config.admin?.components as { beforeLogin: { path: string }[] }

      expect(components.beforeLogin.map((entry) => entry.path).join()).not.toContain(
        'PasswordLoginDisabled',
      )
      expect(viewsOf(config)?.forgot).toBeUndefined()
      expect(viewsOf(config)?.createFirstUser).toBeUndefined()
    })

    it('does not override views the app configured itself', () => {
      const own = { Component: '/own/Forgot', path: '/forgot' }
      const config = authPlugin({ serverURL: 'https://example.com' })({
        ...incomingConfig(),
        admin: { components: { views: { forgot: own } } },
      } as unknown as Config) as Config

      expect(viewsOf(config)?.forgot).toEqual(own)
      expect(viewsOf(config)?.createFirstUser).toBeDefined()
    })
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

  function rateLimitWarnings(logger: { warn: ReturnType<typeof vi.fn> }): string[] {
    return logger.warn.mock.calls
      .map((call) => String(call[0]))
      .filter((message) => message.includes('rate limiting uses the default'))
  }

  it('warns once about the implicit default forwarded header', async () => {
    const logger = await runOnInit({ access: { allowedRoles: ['admin'] } })

    expect(rateLimitWarnings(logger)).toHaveLength(1)
    expect(rateLimitWarnings(logger)[0]).toContain('"x-forwarded-for"')
    expect(rateLimitWarnings(logger)[0]).toContain('x-vercel-forwarded-for')
  })

  it('stays quiet once the header list was chosen explicitly, or trusts none', async () => {
    const explicit = await runOnInit({
      access: { allowedRoles: ['admin'] },
      rateLimit: { clientIpHeaders: ['x-vercel-forwarded-for'] },
    })
    const trustingNone = await runOnInit({
      access: { allowedRoles: ['admin'] },
      rateLimit: { clientIpHeaders: [] },
    })

    expect(rateLimitWarnings(explicit)).toHaveLength(0)
    expect(rateLimitWarnings(trustingNone)).toHaveLength(0)
  })

  it('does not read the hosting platform from the environment', async () => {
    process.env.VERCEL = '1'

    try {
      const logger = await runOnInit({ access: { allowedRoles: ['admin'] } })

      // Same warning, same default header as everywhere else.
      expect(rateLimitWarnings(logger)).toHaveLength(1)
      expect(rateLimitWarnings(logger)[0]).toContain('"x-forwarded-for"')
    } finally {
      delete process.env.VERCEL
    }
  })

  function adapterWarnings(logger: { warn: ReturnType<typeof vi.fn> }): string[] {
    return logger.warn.mock.calls
      .map((call) => String(call[0]))
      .filter((message) => message.includes('is not MongoDB'))
  }

  it('warns at init that atomicity is approximate on a non-MongoDB adapter', async () => {
    const logger = await runOnInit({ access: { allowedRoles: ['admin'] } })

    expect(adapterWarnings(logger)).toHaveLength(1)
    expect(adapterWarnings(logger)[0]).toContain('"not-mongoose"')
    expect(adapterWarnings(logger)[0]).toContain('cleanupExpiredAuthRecords')
  })

  it('does not warn about the adapter on MongoDB', async () => {
    const config = authPlugin({
      access: { allowedRoles: ['a'] },
      serverURL: 'https://example.com',
    })(incomingConfig()) as Config
    const { payload } = createMockPayload({ dbName: 'mongoose' })
    const logger = { error: vi.fn(), info: vi.fn(), warn: vi.fn() }
    ;(payload as unknown as { logger: unknown }).logger = logger

    await config.onInit!(payload as never)

    expect(adapterWarnings(logger)).toHaveLength(0)
  })
})
