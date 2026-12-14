import type { CollectionConfig, Config, Plugin } from 'payload'

import { de } from '@payloadcms/translations/languages/de'
import { en } from '@payloadcms/translations/languages/en'

import type { PayloadAuthPluginConfig, ResolvedAuthPluginOptions } from './types'

import { buildAuthRateLimitsCollection } from './collections/AuthRateLimits'
import { buildMagicLinkTokensCollection } from './collections/MagicLinkTokens'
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
import { pluginTranslations } from './i18n/translations'
import { resolveOptions } from './types'
import { hasAccessRule } from './utilities/access'
import { ensureTtlIndexes } from './utilities/ttlIndexes'
import { findRpIDOriginMismatches } from './utilities/webauthnRP'

/**
 * Passwordless authentication plugin for Payload CMS.
 *
 * Provides a self-hosted passwordless login on top of Payload's *native*
 * session model:
 * - WebAuthn/passkey registration and login (usernameless, conditional UI)
 * - Single-use magic link email login
 * - Optional OAuth social login (Google, Facebook)
 * - Payload-native JWT sessions: same secret, `tokenExpiration`, `sessions`
 *   array, `payload-token` cookie attributes, refresh and logout
 * - German/English admin UI and transactional emails
 *
 * The plugin modifies the incoming Payload config by:
 * 1. Adding internal collections (webauthn-credentials, webauthn-challenges,
 *    magic-link-tokens, auth-rate-limits)
 * 2. Extending the users collection with auth fields, hooks and sessions
 * 3. Registering API endpoints for all auth flows
 * 4. Injecting admin UI components and de/en translations
 * 5. Creating MongoDB TTL indexes for the short-lived collections
 */
export const authPlugin = (pluginOptions: PayloadAuthPluginConfig = {}): Plugin => {
  const options = resolveOptions(pluginOptions)

  return (incomingConfig: Config): Config => {
    const config = { ...incomingConfig }

    // An app (or another plugin) may have disabled Payload's local strategy.
    // Native sessions require it, so it is overridden — but the operator is
    // told about it on init instead of silently getting a different auth setup.
    const incomingUsersAuth = incomingConfig.collections?.find(
      (collection) => collection.slug === options.usersSlug,
    )?.auth
    const hadDisabledLocalStrategy =
      typeof incomingUsersAuth === 'object' &&
      incomingUsersAuth !== null &&
      Boolean((incomingUsersAuth as { disableLocalStrategy?: unknown }).disableLocalStrategy)

    // Resolve the admin route from the Payload config — used as the default
    // post-login redirect target across all auth flows.
    options.adminRoute = incomingConfig.routes?.admin ?? '/admin'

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

    // --- 4. i18n (German + English) and admin UI components ---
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

      if (hadDisabledLocalStrategy) {
        payload.logger.warn(
          "authPlugin re-enabled Payload's local auth strategy (auth.disableLocalStrategy was set on the users collection). Native sessions, refresh and logout depend on it, and access.isAllowed/allowedRoles/allowedDomains are enforced for every login through the beforeLogin hook.",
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

      if (options.rateLimit.clientIpHeaders.includes('x-forwarded-for')) {
        payload.logger.warn(
          'payload-auth-pwless: rate limiting trusts the x-forwarded-for header. This is only ' +
            'safe behind a proxy that overwrites it (nginx proxy_add_x_forwarded_for, Vercel, ' +
            '...). Set rateLimit.clientIpHeaders explicitly for any other topology, or to [] to ' +
            'trust no header at all.',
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
 * Registers the plugin's translations inside Payload's i18n configuration so
 * the admin UI follows the panel's language switcher, and the consuming app can
 * override every string through its own `i18n.translations`.
 *
 * `supportedLanguages` values must be real Payload language objects
 * (`{ dateFNSKey, translations }`), not language codes — that is what
 * `initI18n` reads. The app's own `supportedLanguages` entries win, so an app
 * can still drop German.
 */
function mergeI18n(config: Config): Config['i18n'] {
  const existing = config.i18n as
    | {
        fallbackLanguage?: string
        supportedLanguages?: Record<string, unknown>
        translations?: Record<string, Record<string, unknown>>
      }
    | undefined

  return {
    ...(existing ?? {}),
    supportedLanguages: {
      de,
      en,
      ...(existing?.supportedLanguages ?? {}),
    },
    translations: {
      ...(existing?.translations ?? {}),
      de: { ...(existing?.translations?.de ?? {}), ...pluginTranslations.de },
      en: { ...(existing?.translations?.en ?? {}), ...pluginTranslations.en },
    },
  } as unknown as Config['i18n']
}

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
        context: options.adminUI.context,
        promptAfterLogin: options.webauthn.promptAfterLogin,
        redirectPath,
        showPasskey: options.enableWebAuthn,
      },
      path: '@trieb.work/payload-auth-pwless/client#AdminMagicLinkLogin',
    })
  }

  if (options.enableWebAuthn || options.adminUI.oauthProviders.length > 0) {
    afterLogin.push({
      clientProps: {
        context: options.adminUI.context,
        oauthProviders: options.adminUI.oauthProviders,
        promptAfterLogin: options.webauthn.promptAfterLogin,
        redirectPath,
        showPasskey: options.enableWebAuthn,
      },
      path: '@trieb.work/payload-auth-pwless/client#AdminLoginButtons',
    })
  }

  if (options.enableWebAuthn && options.webauthn.promptAfterLogin) {
    // "Add a passkey for this device?" prompt after a successful login. The
    // dismissal is remembered per device for `promptReminderDays`.
    beforeDashboard.push({
      clientProps: {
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
      // and no `sessions` field, which breaks refresh and logout. Setting it to
      // `undefined` (rather than merely not passing it) also overrides an app
      // or another plugin that turned it on.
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
        createTrackLastLoginHook(options.usersSlug),
      ],
      // Applies the access rules to *every* login, including Payload's own
      // email+password login and the password-reset flow, and also runs for the
      // magic link and passkey sessions this plugin creates.
      beforeLogin: [...(existingHooks.beforeLogin || []), createBeforeLoginAccessGuard(options)],
    },
  }
}
