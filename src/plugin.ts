import type {
  AuthStrategyFunction,
  AuthStrategyResult,
  CollectionConfig,
  Config,
  Plugin,
} from 'payload'

import type { PayloadAuthPluginConfig, ResolvedAuthPluginOptions } from './types'

import { buildAuthRateLimitsCollection } from './collections/AuthRateLimits'
import { buildMagicLinkTokensCollection } from './collections/MagicLinkTokens'
import { buildSessionsCollection } from './collections/Sessions'
import { buildWebAuthnChallengesCollection } from './collections/WebAuthnChallenges'
import { buildWebAuthnCredentialsCollection } from './collections/WebAuthnCredentials'
import { createAgentLoginEndpoint } from './endpoints/agent-login'
import { createLogoutEndpoints } from './endpoints/logout'
import { createMagicLinkEndpoints } from './endpoints/magic-link'
import { createOAuthEndpoints } from './endpoints/oauth'
import { createOnboardingEndpoints } from './endpoints/onboarding'
import { createRefreshEndpoints } from './endpoints/refresh'
import { createWebAuthnEndpoints } from './endpoints/webauthn'
import { buildUserFields } from './fields/userFields'
import { createRevokeSessionsOnAccessChangeHook } from './hooks/accessChange'
import { createBeforeLoginAccessGuard } from './hooks/accessGuard'
import { createTrackLastLoginHook } from './hooks/afterLogin'
import { pluginTranslationsFor } from './i18n/translations'
import {
  AUTH_STRATEGY_NAME,
  DEFAULT_WEBAUTHN_COLLECTION_SLUG,
  PLUGIN_CONFIG_KEY,
  resolveOptions,
} from './types'
import { hasAccessRule } from './utilities/access'
import { asLoosePayload } from './utilities/loosePayload'
import { cleanupExpiredSessions } from './utilities/session'
import { verifyAccessToken } from './utilities/tokens'
import { ensureTtlIndexes } from './utilities/ttlIndexes'
import { findRpIDOriginMismatches } from './utilities/webauthnRP'

/**
 * Passwordless authentication plugin for Payload CMS.
 *
 * Provides a complete, self-hosted authentication system:
 * - WebAuthn/passkey support (registration + authentication)
 * - Magic link email login
 * - OAuth social login (Google, Facebook)
 * - Custom session management with refresh tokens (HttpOnly cookies)
 * - Optional application contexts with per-context session lifetimes,
 *   login paths, and email branding
 * - Last login tracking (timestamp + IP)
 * - Scheduled cleanup of expired sessions
 *
 * The plugin modifies the incoming Payload config by:
 * 1. Adding new collections (webauthn-credentials, sessions)
 * 2. Extending the users collection with auth fields, hooks, and a custom
 *    JWT auth strategy (replacing the local email+password strategy)
 * 3. Registering API endpoints for all auth flows
 * 4. Registering a scheduled Payload job to clean up expired sessions
 */
export const authPlugin = (pluginOptions: PayloadAuthPluginConfig = {}): Plugin => {
  const options = resolveOptions(pluginOptions)
  const webauthnSlug = pluginOptions.webauthnCollectionSlug ?? DEFAULT_WEBAUTHN_COLLECTION_SLUG

  return (incomingConfig: Config): Config => {
    const config = { ...incomingConfig }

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

    // --- 1. Add new collections ---
    config.collections = [
      ...(config.collections || []),
      buildWebAuthnCredentialsCollection({ usersSlug: options.usersSlug, webauthnSlug }),
      buildWebAuthnChallengesCollection({
        challengesSlug: options.challengesSlug,
        usersSlug: options.usersSlug,
      }),
      buildMagicLinkTokensCollection({
        magicLinkTokensSlug: options.magicLinkTokensSlug,
        usersSlug: options.usersSlug,
      }),
      buildAuthRateLimitsCollection({ rateLimitSlug: options.rateLimitSlug }),
      buildSessionsCollection({ sessionsSlug: options.sessionsSlug, usersSlug: options.usersSlug }),
    ]

    // --- 2. Extend the users collection ---
    config.collections = config.collections.map((collection) => {
      if (collection.slug === options.usersSlug) {
        return extendUsersCollection(collection, options)
      }
      return collection
    })

    // --- 3. Register API endpoints ---
    const endpoints = [
      ...(options.enableMagicLink ? createMagicLinkEndpoints(options) : []),
      ...(options.enableWebAuthn ? createWebAuthnEndpoints(options, webauthnSlug) : []),
      ...(options.enableOAuth ? createOAuthEndpoints(options) : []),
      ...createRefreshEndpoints(options),
      ...createLogoutEndpoints(options),
      ...(options.enableOnboarding ? createOnboardingEndpoints(options) : []),
      ...(options.enableAgentLogin ? [createAgentLoginEndpoint(options)] : []),
    ]

    config.endpoints = [...(config.endpoints || []), ...endpoints]

    // --- 4. Merge the plugin's admin translations ---
    config.i18n = mergeI18n(config)

    // --- 5. Inject admin panel login components ---
    // Magic link form above Payload's login form (beforeLogin) and
    // OAuth/passkey buttons below it (afterLogin). Opt out via
    // `adminUI.enabled: false`.
    if (options.adminUI.enabled) {
      const redirectPath = options.adminUI.redirectPath ?? options.adminRoute

      const beforeLogin = [...(config.admin?.components?.beforeLogin || [])]
      const afterLogin = [...(config.admin?.components?.afterLogin || [])]

      if (options.enableMagicLink) {
        beforeLogin.push({
          clientProps: {
            context: options.adminUI.context,
            redirectPath,
          },
          path: '@trieb.work/payload-auth-pwless/client#AdminMagicLinkLogin',
        })
      }

      if (options.enableWebAuthn || options.adminUI.oauthProviders.length > 0) {
        afterLogin.push({
          clientProps: {
            context: options.adminUI.context,
            oauthProviders: options.adminUI.oauthProviders,
            redirectPath,
            showPasskey: options.enableWebAuthn,
          },
          path: '@trieb.work/payload-auth-pwless/client#AdminLoginButtons',
        })
      }

      config.admin = {
        ...(config.admin || {}),
        components: {
          ...(config.admin?.components || {}),
          afterLogin,
          beforeLogin,
        },
      }
    }

    // --- 6. Startup checks and MongoDB TTL indexes ---
    const previousOnInit = config.onInit

    config.onInit = async (payload) => {
      if (typeof previousOnInit === 'function') {
        await previousOnInit(payload)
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
        // directly in front of the app overwrites or appends to it on every
        // request. Setting `rateLimit.clientIpHeaders` explicitly acknowledges
        // that and silences this message.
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

      // TTL indexes are MongoDB-only; other adapters sweep with
      // `cleanupExpiredAuthRecords` (see the README).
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

    // --- 7. Register scheduled job for session cleanup ---
    // Uses PayloadCMS 3 Jobs Queue. The task is auto-queued by its `schedule`.
    // To actually execute the queued jobs, the root config must also configure
    // `jobs.autoRun` (or use Vercel Cron / a custom runner on serverless).
    if (options.sessionCleanup.enabled) {
      config.jobs = {
        ...(config.jobs || {}),
        tasks: [
          ...(config.jobs?.tasks || []),
          {
            slug: 'cleanup-expired-sessions',
            handler: async ({ req }) => {
              const deletedCount = await cleanupExpiredSessions(req.payload, options.sessionsSlug)
              req.payload.logger.info({ deletedCount }, 'Session cleanup completed')
              return { output: { deletedCount } }
            },
            label: 'Cleanup Expired Sessions',
            schedule: [
              {
                cron: options.sessionCleanup.cron,
                queue: options.sessionCleanup.queue,
              },
            ],
          },
        ],
      }
    }

    return config
  }
}

/**
 * Extends the users collection with auth-related fields, hooks, and config.
 */
function extendUsersCollection(
  collection: CollectionConfig,
  options: ResolvedAuthPluginOptions,
): CollectionConfig {
  const existingFields = collection.fields || []
  const existingHooks = collection.hooks || {}

  return {
    ...collection,
    auth: {
      ...(typeof collection.auth === 'object' ? collection.auth : {}),
      cookies: {
        sameSite: 'Lax' as const,
        secure: options.cookieSecure,
      },
      disableLocalStrategy: true,
      lockTime: 600_000, // 10 minutes
      maxLoginAttempts: 5,
      strategies: [
        {
          name: AUTH_STRATEGY_NAME,
          authenticate: createAuthStrategy(options),
        },
      ],
      tokenExpiration: options.tokens.accessTokenLifetime,
      useSessions: false,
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
      // Applies the access rules to *every* login, including Payload's own
      // email+password login and the password-reset flow. It fires as soon as
      // the flows in the next layer issue their sessions through Payload.
      beforeLogin: [...(existingHooks.beforeLogin || []), createBeforeLoginAccessGuard(options)],
    },
  }
}

/**
 * Custom auth strategy for Payload's admin panel and API.
 *
 * Extracts the JWT from the `payload-token` cookie or Authorization header,
 * verifies it with PAYLOAD_SECRET (HS256), and returns the user document.
 * This replaces Payload's built-in local strategy (email+password).
 */
function createAuthStrategy(options: ResolvedAuthPluginOptions): AuthStrategyFunction {
  return async ({ headers, isGraphQL, payload }) => {
    try {
      // Extract token from Authorization header or cookie
      const authHeader = headers.get('authorization') || headers.get('Authorization')
      let token: null | string = null

      if (authHeader?.startsWith('JWT ') || authHeader?.startsWith('Bearer ')) {
        token = authHeader.split(' ')[1]
      }

      if (!token) {
        const cookieHeader = headers.get('cookie') || ''
        const match = cookieHeader.match(/payload-token=([^;]+)/)
        token = match?.[1] || null
      }

      if (!token) {
        return { user: null }
      }

      const claims = await verifyAccessToken(token)

      if (!claims.id || claims.collection !== options.usersSlug) {
        return { user: null }
      }

      const user = await asLoosePayload(payload).findByID({
        id: claims.id,
        collection: options.usersSlug,
        depth: isGraphQL ? 0 : 1,
      })

      if (!user) {
        return { user: null }
      }

      const authedUser = { ...user, _strategy: AUTH_STRATEGY_NAME, collection: options.usersSlug }
      return { user: authedUser as unknown as AuthStrategyResult['user'] }
    } catch {
      return { user: null }
    }
  }
}

/**
 * The language Payload itself falls back to when an app configures no `i18n`
 * at all (`sanitizeConfig` defaults to `{ supportedLanguages: { en } }`).
 */
const PAYLOAD_DEFAULT_LANGUAGE = 'en'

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
 * all — keeps exactly the language list it chose. Only languages the app
 * already supports receive plugin copy: the German copy for `de`, and the
 * English copy for every other language, so plugin strings fall back to English
 * instead of rendering raw translation keys.
 *
 * The app's own strings always win, key by key.
 */
function mergeI18n(config: Config): Config['i18n'] {
  const existing = config.i18n as
    | {
        fallbackLanguage?: string
        supportedLanguages?: Record<string, unknown>
        translations?: Record<string, Record<string, unknown>>
      }
    | undefined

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
