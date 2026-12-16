import type { I18nOptions } from '@payloadcms/translations'
import type { CollectionConfig, Config, Plugin } from 'payload'

import type { PayloadAuthPluginConfig, ResolvedAuthPluginOptions } from './types.js'

import { buildAuthRateLimitsCollection } from './collections/AuthRateLimits.js'
import { buildMagicLinkTokensCollection } from './collections/MagicLinkTokens.js'
import { buildWebAuthnChallengesCollection } from './collections/WebAuthnChallenges.js'
import { buildWebAuthnCredentialsCollection } from './collections/WebAuthnCredentials.js'
import { createAgentLoginEndpoint } from './endpoints/agent-login.js'
import { createLogoutEndpoints } from './endpoints/logout.js'
import { createMagicLinkEndpoints } from './endpoints/magic-link.js'
import { createOAuthEndpoints } from './endpoints/oauth.js'
import { createOnboardingEndpoints } from './endpoints/onboarding.js'
import { createRefreshEndpoints } from './endpoints/refresh.js'
import { createWebAuthnEndpoints } from './endpoints/webauthn.js'
import { buildUserFields } from './fields/userFields.js'
import { createRevokeSessionsOnAccessChangeHook } from './hooks/accessChange.js'
import { createBeforeLoginAccessGuard } from './hooks/accessGuard.js'
import { createTrackLastLoginHook } from './hooks/afterLogin.js'
import { createBeforeOperationGuard } from './hooks/beforeOperation.js'
import { pluginTranslationsFor } from './i18n/translations.js'
import { PLUGIN_CONFIG_KEY, resolveOptions } from './types.js'
import { hasAccessRule } from './utilities/access.js'
import { ensureTtlIndexes } from './utilities/ttlIndexes.js'
import { findRpIDOriginMismatches } from './utilities/webauthnRP.js'

/**
 * Passwordless authentication plugin for Payload CMS.
 *
 * Provides a self-hosted passwordless login on top of Payload's *native*
 * session model:
 * - WebAuthn/passkey registration and login (usernameless, conditional UI)
 * - Single-use magic link email login
 * - Optional OAuth social login (Google, Facebook, Microsoft Entra ID)
 * - Payload-native JWT sessions: same secret, `tokenExpiration`, `sessions`
 *   array, `payload-token` cookie attributes, refresh and logout
 * - German/English admin UI and transactional emails
 *
 * The plugin modifies the incoming Payload config by:
 * 1. Adding internal collections (webauthn-credentials, webauthn-challenges,
 *    magic-link-tokens, auth-rate-limits)
 * 2. Extending the users collection with auth fields, hooks and sessions
 * 3. Registering API endpoints for all auth flows
 * 4. Injecting admin UI components and the plugin's German/English translations
 *    into the languages the app already supports
 * 5. Creating MongoDB TTL indexes for the short-lived collections
 */
export const authPlugin = (pluginOptions: PayloadAuthPluginConfig = {}): Plugin => {
  const options = resolveOptions(pluginOptions)

  return (incomingConfig: Config): Config => {
    const config = { ...incomingConfig }

    // Native sessions need Payload's local strategy: it verifies the session
    // JWT, extends it on refresh and removes it on logout. An app that switched
    // it off would silently get a different auth setup than the one it
    // configured, so refuse to start instead of overriding it. Password login
    // is switched off with `passwordLogin.enabled: false` (the default), which
    // keeps the strategy and rejects the password endpoints.
    const incomingUsersAuth = incomingConfig.collections?.find(
      (collection) => collection.slug === options.usersSlug,
    )?.auth

    if (
      typeof incomingUsersAuth === 'object' &&
      incomingUsersAuth !== null &&
      (incomingUsersAuth as { disableLocalStrategy?: unknown }).disableLocalStrategy
    ) {
      throw new Error(
        `payload-auth-pwless: the "${options.usersSlug}" collection sets auth.disableLocalStrategy, ` +
          "but the plugin's native sessions require Payload's local strategy (it verifies, refreshes " +
          'and revokes the session token). Remove `disableLocalStrategy`; password login, password ' +
          'reset and first-user registration stay rejected unless you set ' +
          '`passwordLogin: { enabled: true }`.',
      )
    }

    // Resolve the admin route from the Payload config — used as the default
    // post-login redirect target across all auth flows.
    options.adminRoute = incomingConfig.routes?.admin ?? '/admin'
    options.apiRoute = incomingConfig.routes?.api ?? '/api'
    options.clientApiBase = `${incomingConfig.serverURL ?? ''}${options.apiRoute}`

    // Resolved slugs, readable at runtime by helpers that only receive a
    // `payload` instance (e.g. `cleanupExpiredAuthRecords`).
    config.custom = {
      ...(config.custom ?? {}),
      [PLUGIN_CONFIG_KEY]: {
        challengesSlug: options.challengesSlug,
        magicLinkTokensSlug: options.magicLinkTokensSlug,
        rateLimitSlug: options.rateLimitSlug,
      },
    }

    // --- 1. Add internal collections ---
    config.collections = [
      ...(config.collections || []),
      buildWebAuthnCredentialsCollection({
        usersSlug: options.usersSlug,
        webauthnSlug: options.webauthnSlug,
      }),
      buildWebAuthnChallengesCollection({
        challengesSlug: options.challengesSlug,
        usersSlug: options.usersSlug,
      }),
      buildMagicLinkTokensCollection({
        magicLinkTokensSlug: options.magicLinkTokensSlug,
        usersSlug: options.usersSlug,
      }),
      buildAuthRateLimitsCollection({ rateLimitSlug: options.rateLimitSlug }),
    ]

    // --- 2. Extend the users collection ---
    config.collections = config.collections.map((collection) =>
      collection.slug === options.usersSlug ?
        extendUsersCollection(collection, options)
      : collection,
    )

    // --- 3. Register API endpoints ---
    config.endpoints = [
      ...(config.endpoints || []),
      ...(options.enableMagicLink ? createMagicLinkEndpoints(options) : []),
      ...(options.enableWebAuthn ? createWebAuthnEndpoints(options, options.webauthnSlug) : []),
      ...(options.enableOAuth ? createOAuthEndpoints(options) : []),
      ...createRefreshEndpoints(options),
      ...createLogoutEndpoints(options),
      ...(options.enableOnboarding ? createOnboardingEndpoints(options) : []),
      ...(options.enableAgentLogin ? [createAgentLoginEndpoint(options)] : []),
    ]

    // --- 4. i18n (merged into the app's supported languages) and admin UI ---
    config.i18n = mergeI18n(config)

    if (options.adminUI.enabled) {
      config.admin = injectAdminComponents(config.admin, options)
    }

    // --- 5. MongoDB TTL indexes for the short-lived collections ---
    const previousOnInit = config.onInit

    config.onInit = async (payload) => {
      if (typeof previousOnInit === 'function') {
        await previousOnInit(payload)
      }

      if (payload.db.name !== 'mongoose') {
        payload.logger.warn(
          `payload-auth-pwless: the "${payload.db.name}" database adapter is not MongoDB. ` +
            'Single-use magic link and challenge consumption and the rate limit counters are ' +
            'atomic only on MongoDB (a conditional update / findOneAndUpdate); on other adapters ' +
            'they are read-then-write, so two concurrent requests can both succeed and a rate ' +
            'limit can be exceeded by the number of in-flight requests. Expired rows are also ' +
            'not swept automatically — run `cleanupExpiredAuthRecords` on a schedule. See the ' +
            'README section "Non-MongoDB databases".',
        )
      }

      if (!hasAccessRule(options.access) && !options.access.allowAllExistingUsers) {
        // Loud on purpose: without a rule every login path denies, and an
        // operator who upgrades into that state must find out from the log, not
        // from a support ticket.
        payload.logger.error(
          [
            'SECURITY: payload-auth-pwless has no access rule configured.',
            'Every login path (magic link, passkey, OAuth, password login, password reset,',
            'token refresh) is DENIED until exactly one of the following is configured:',
            '  access: { isAllowed: async ({ user, req, method }) => user?.active === true }',
            "  access: { allowedRoles: ['admin'], roleFields: ['roles'] }",
            "  access: { allowedDomains: ['example.com'] }",
            'or, to deliberately admit every existing user of the users collection:',
            '  access: { allowAllExistingUsers: true }',
            'See README "Access control" for details.',
          ].join('\n'),
        )
      } else if (!hasAccessRule(options.access) && options.access.allowAllExistingUsers) {
        payload.logger.warn(
          'payload-auth-pwless: access.allowAllExistingUsers is enabled — every existing user of ' +
            `"${options.usersSlug}" may log in. Make sure the collection itself is your allowlist.`,
        )
      }

      for (const problem of findRpIDOriginMismatches(options)) {
        payload.logger.error(`SECURITY: WebAuthn rpID/origin mismatch. ${problem}`)
      }

      if (
        options.rateLimit.enabled &&
        !options.rateLimit.clientIpHeadersExplicit &&
        options.rateLimit.clientIpHeaders.length > 0
      ) {
        // The plugin cannot see the proxy in front of the app, so it never
        // assumes one: a forwarded header is only trustworthy when the component
        // directly in front of the app overwrites it on every request. Setting
        // `rateLimit.clientIpHeaders` explicitly acknowledges that and silences
        // this message.
        const list = options.rateLimit.clientIpHeaders.map((header) => `"${header}"`).join(', ')

        payload.logger.warn(
          `payload-auth-pwless: rate limiting uses the default forwarded header(s) ${list}. ` +
            'A forwarded header is only trustworthy when the component directly in front of ' +
            'your app overwrites or appends to it on every request (nginx ' +
            '`proxy_add_x_forwarded_for`, a load balancer, a CDN). Anywhere else a client can ' +
            'send the header itself and get a fresh rate limit bucket per request. Set ' +
            '`rateLimit.clientIpHeaders` to the header your edge controls (e.g. ' +
            "`['x-vercel-forwarded-for']` on Vercel), or to `[]` to trust no header: all " +
            'clients then share one bucket.',
        )
      }

      await ensureTtlIndexes(payload, [
        {
          name: `${options.challengesSlug}_expires_at_ttl`,
          collection: options.challengesSlug,
          field: 'expiresAt',
        },
        {
          name: `${options.magicLinkTokensSlug}_expires_at_ttl`,
          collection: options.magicLinkTokensSlug,
          field: 'expiresAt',
        },
        {
          name: `${options.rateLimitSlug}_expires_at_ttl`,
          collection: options.rateLimitSlug,
          field: 'expiresAt',
        },
      ])
    }

    return config
  }
}

/**
 * The language Payload itself falls back to when an app configures no `i18n`
 * at all (`sanitizeConfig` defaults to `{ supportedLanguages: { en } }`).
 */
const PAYLOAD_DEFAULT_LANGUAGE = 'en'

/**
 * Shape of the i18n options this function reads and returns. Typed against
 * Payload's own `I18nOptions`, because the merged value is handed back as
 * `config.i18n`.
 */
type PluginI18nOptions = {
  supportedLanguages?: Record<string, unknown>
  translations?: Record<string, Record<string, unknown>>
} & Pick<I18nOptions, 'fallbackLanguage'>

/**
 * Deep merge used for the plugin's i18n copy: the app's strings are merged on
 * top of the plugin's, key by key, so overriding `magicLink.submit` keeps every
 * other plugin string intact (Payload itself only merges per language, never
 * per key).
 */
function mergeTranslations(
  base: Record<string, unknown>,
  override: Record<string, unknown>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...base }

  for (const [key, value] of Object.entries(override)) {
    const previous = merged[key]

    merged[key] =
      isPlainObject(previous) && isPlainObject(value) ? mergeTranslations(previous, value) : value
  }

  return merged
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Registers the plugin's translations inside Payload's i18n configuration so
 * the admin UI follows the panel's language switcher, and the consuming app can
 * override every string through its own `i18n.translations`.
 *
 * **The plugin never adds a language.** `supportedLanguages` is passed through
 * untouched, so an app that configured German, English, French — or nothing at
 * all — keeps exactly the language list it chose; the plugin does not smuggle
 * `de`/`en` into it. Only languages the app already supports receive plugin
 * copy: the German copy for `de`, and the English copy for every other
 * language, so plugin strings fall back to English instead of rendering raw
 * translation keys.
 *
 * The app's own strings always win, key by key.
 */
function mergeI18n(config: Config): Config['i18n'] {
  const existing = config.i18n as PluginI18nOptions | undefined

  const appLanguages = Object.keys(existing?.supportedLanguages ?? {})
  const languages = appLanguages.length > 0 ? appLanguages : [PAYLOAD_DEFAULT_LANGUAGE]

  const translations: Record<string, Record<string, unknown>> = {
    ...(existing?.translations ?? {}),
  }

  for (const language of languages) {
    translations[language] = mergeTranslations(
      { ...pluginTranslationsFor(language) },
      translations[language] ?? {},
    )
  }

  return {
    ...(existing ?? {}),
    translations,
  } as unknown as Config['i18n']
}

type AdminViews = NonNullable<NonNullable<Config['admin']>['components']>['views']

function injectAdminComponents(
  admin: Config['admin'],
  options: ResolvedAuthPluginOptions,
): Config['admin'] {
  const redirectPath = options.adminUI.redirectPath ?? options.adminRoute

  const beforeLogin = [...(admin?.components?.beforeLogin || [])]
  const afterLogin = [...(admin?.components?.afterLogin || [])]
  const beforeDashboard = [...(admin?.components?.beforeDashboard || [])]

  if (options.enableMagicLink) {
    beforeLogin.push({
      clientProps: {
        apiBase: options.clientApiBase,
        context: options.adminUI.context,
        promptAfterLogin: options.webauthn.promptAfterLogin,
        redirectPath,
        showPasskey: options.enableWebAuthn,
      },
      path: '@trieb.work/payload-auth-pwless/client#AdminMagicLinkLogin',
    })
  }

  // Payload renders its email/password form, the "Forgot password?" link and the
  // create-first-user page whenever the local strategy is registered. With
  // password login off those only lead to `403`s, so remove them from the UI.
  const views: Record<string, unknown> = { ...admin?.components?.views }

  if (!options.passwordLogin.enabled) {
    beforeLogin.push({ path: '@trieb.work/payload-auth-pwless/client#PasswordLoginDisabled' })

    // An app that customised these views keeps its own.
    for (const [key, variant] of [
      ['forgot', 'forgot'],
      ['createFirstUser', 'createFirstUser'],
    ] as const) {
      if (!views[key]) {
        views[key] = {
          Component: {
            clientProps: { variant },
            path: '@trieb.work/payload-auth-pwless/client#PasswordLoginDisabledView',
          },
          path: variant === 'forgot' ? '/forgot' : '/create-first-user',
        }
      }
    }
  }

  // `AdminMagicLinkLogin` already renders the passkey button (and the autofill)
  // whenever magic links are on, so the button group only adds its own passkey
  // button when it is the sole passkey entry point.
  const passkeyInButtonGroup = options.enableWebAuthn && !options.enableMagicLink

  if (passkeyInButtonGroup || options.adminUI.oauthProviders.length > 0) {
    afterLogin.push({
      clientProps: {
        apiBase: options.clientApiBase,
        context: options.adminUI.context,
        oauthProviders: options.adminUI.oauthProviders,
        promptAfterLogin: options.webauthn.promptAfterLogin,
        redirectPath,
        showPasskey: passkeyInButtonGroup,
      },
      path: '@trieb.work/payload-auth-pwless/client#AdminLoginButtons',
    })
  }

  if (options.enableWebAuthn && options.webauthn.promptAfterLogin) {
    // "Add a passkey for this device?" prompt after a successful login. The
    // dismissal is remembered per device for `promptReminderDays`.
    beforeDashboard.push({
      clientProps: {
        apiBase: options.clientApiBase,
        reminderDays: options.webauthn.promptReminderDays,
      },
      path: '@trieb.work/payload-auth-pwless/client#AddPasskeyPrompt',
    })
  }

  return {
    ...(admin || {}),
    components: {
      ...(admin?.components || {}),
      afterLogin,
      beforeDashboard,
      beforeLogin,
      views: views as AdminViews,
    },
  }
}

/**
 * Extends the users collection with the plugin's fields and the native session
 * configuration.
 *
 * SESSION PARITY (see the v0.2.0 → v0.3.0 migration notes): Payload only
 * injects its `sessions` array field, registers its `local-jwt` strategy and
 * lets `refreshOperation` extend a session when the local strategy is enabled.
 * A plugin that installs its own auth strategy with a hand-rolled secret (as
 * v0.2.0 did) produces tokens Payload cannot verify — sessions then die as soon
 * as the browser tries to refresh them. This plugin therefore keeps Payload's
 * own strategy and signs its sessions with Payload's helpers.
 */
function extendUsersCollection(
  collection: CollectionConfig,
  options: ResolvedAuthPluginOptions,
): CollectionConfig {
  const existingFields = collection.fields || []
  const existingHooks = collection.hooks || {}
  const existingAuth = typeof collection.auth === 'object' ? collection.auth : {}

  return {
    ...collection,
    auth: {
      ...existingAuth,
      cookies: {
        sameSite: 'Lax' as const,
        ...(existingAuth.cookies ?? {}),
        secure: existingAuth.cookies?.secure ?? options.cookieSecure,
      },
      // Required: without the local strategy Payload registers no JWT strategy
      // and no `sessions` field, which breaks refresh and logout. The plugin
      // refuses to start when an app turned it off (see `authPlugin`), so this
      // is never an override of an explicit choice.
      disableLocalStrategy: undefined,
      lockTime: existingAuth.lockTime ?? 600_000, // 10 minutes
      maxLoginAttempts: existingAuth.maxLoginAttempts ?? 5,
      tokenExpiration: existingAuth.tokenExpiration ?? options.tokens.accessTokenLifetime,
      useSessions: true,
    },
    fields: [...existingFields, ...buildUserFields(options)],
    hooks: {
      ...existingHooks,
      // Revokes every session of a user whose roles, email or application
      // context changed, so a role that is taken away also takes the sessions
      // issued under it.
      afterChange: [
        ...(existingHooks.afterChange || []),
        createRevokeSessionsOnAccessChangeHook(options),
      ],
      afterLogin: [
        ...(existingHooks.afterLogin || []),
        createTrackLastLoginHook(options.usersSlug, {
          forwardedForIndex: options.rateLimit.forwardedForIndex,
          headers: options.rateLimit.clientIpHeaders,
        }),
      ],
      // Guards the Payload operations that bypass the plugin's endpoints:
      // native token refresh (access rules), and the password endpoints
      // (rejected unless `passwordLogin.enabled`, rate limited otherwise).
      beforeOperation: [
        ...(existingHooks.beforeOperation || []),
        createBeforeOperationGuard(options),
      ],
      // Applies the access rules to *every* login, including Payload's own
      // email+password login and the password-reset flow, and also runs for the
      // magic link and passkey sessions this plugin creates.
      beforeLogin: [...(existingHooks.beforeLogin || []), createBeforeLoginAccessGuard(options)],
    },
  }
}
