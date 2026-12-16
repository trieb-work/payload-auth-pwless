import type { Payload, PayloadRequest } from 'payload'

import { DEFAULT_ROLE_DOCUMENT_KEYS } from './utilities/access.js'

/**
 * Default lifetime of the Payload auth JWT (and of the matching entry in the
 * user's `sessions` array) in seconds.
 *
 * This matches Payload's own default (`auth.tokenExpiration = 7200`) so that a
 * session created by this plugin behaves exactly like a native login session.
 * Raise it (e.g. 90 days) together with `admin.autoRefresh: true` for
 * long-lived admin sessions.
 */
export const DEFAULT_ACCESS_TOKEN_LIFETIME = 2 * 60 * 60

/**
 * Default magic link validity in seconds (15 minutes).
 */
export const DEFAULT_MAGIC_LINK_VALIDITY = 15 * 60

/**
 * WebAuthn ceremonies are deliberately short-lived to limit the replay window.
 */
export const DEFAULT_CHALLENGE_TTL_SECONDS = 5 * 60

/**
 * Key under which the plugin publishes its resolved collection slugs on
 * `payload.config.custom`, so helpers that only receive a `payload` instance
 * (such as `cleanupExpiredAuthRecords`) use the slugs the plugin was configured
 * with instead of assuming the defaults.
 */
export const PLUGIN_CONFIG_KEY = 'payloadAuthPwless'

/**
 * Default collection slugs used by the plugin.
 */
export const DEFAULT_USERS_COLLECTION_SLUG = 'users'
export const DEFAULT_WEBAUTHN_COLLECTION_SLUG = 'webauthn-credentials'
export const DEFAULT_CHALLENGES_COLLECTION_SLUG = 'webauthn-challenges'
export const DEFAULT_MAGIC_LINK_TOKENS_COLLECTION_SLUG = 'magic-link-tokens'
export const DEFAULT_RATE_LIMITS_COLLECTION_SLUG = 'auth-rate-limits'

/**
 * Maximum number of passkeys a single user may register.
 */
export const DEFAULT_MAX_PASSKEYS_PER_USER = 20

/**
 * Cookie that binds a WebAuthn ceremony to the browser that started it.
 */
export const CHALLENGE_COOKIE_NAME = 'payload-auth-challenge'

/**
 * Path the challenge cookie is scoped to (below Payload's configured API route,
 * `routes.api`). Keeping it narrow means the cookie is not sent with regular
 * admin/api traffic.
 */
export function challengeCookiePath(apiRoute: string): string {
  return `${apiRoute}/auth/webauthn`
}

/**
 * Languages the plugin ships *admin UI* copy for. Payload's language switcher
 * only ever offers the languages the host app configured, and the plugin merges
 * its strings into those; email copy is not limited to this set (see
 * `MagicLinkEmailConfig.messages`).
 */
export type PluginLanguage = 'de' | 'en'

/**
 * Shape of a social account entry stored on the user document.
 */
export interface SocialAccount {
  email?: string
  provider: string
  providerId: string
}

/**
 * Branding options for the plugin's transactional emails. Emails are built with
 * inline CSS and a plain-text alternative, so they render in every mainstream
 * client without external assets.
 */
export interface EmailBrandingConfig {
  /** Legal/help text shown in the footer. */
  footerText?: string
  /**
   * Force a language for the emails, as a BCP-47 tag (`'de'`, `'de-DE'`,
   * `'fr'`). Defaults to the request language and falls back to English for
   * every language the plugin does not ship copy for.
   */
  locale?: string
  /** Absolute URL of a logo image shown in the header. */
  logoUrl?: string
  /** Hex color used for the call-to-action button and accents. */
  primaryColor?: string
  /** Product name shown in the header and text. */
  productName?: string
}

/**
 * The texts of a transactional email, all optional so an app can replace single
 * strings instead of the whole mail.
 */
export interface EmailMessageOverrides {
  /** The first paragraph. */
  body?: string
  /** Label of the call-to-action button. */
  buttonLabel?: string
  /** Hint shown under the button with the raw URL as a fallback. */
  fallbackNote?: string
  /** Small print under the button. */
  note?: string
  /** Inbox preview line. */
  preheader?: string
  /** Mail subject. */
  subject?: string
  /** Headline of the mail. */
  title?: string
}

/**
 * The texts of one mail, as passed to `translate`.
 */
export type EmailMessageKey = keyof EmailMessageOverrides

/**
 * Which mail is being rendered.
 */
export type EmailTemplateName = 'magicLink' | 'passkeyAdded'

/**
 * Arguments passed to the `email.translate` callback.
 */
export interface EmailMessageTranslateArgs {
  /**
   * The text that would be used without this callback, with `variables` already
   * substituted. Return it unchanged (or `undefined`) to keep the built-in copy.
   */
  defaultText: string
  /** Which text is being built. */
  key: EmailMessageKey
  /** The resolved language tag, e.g. `'de'`, `'de-DE'` or `'fr'`. */
  language: string
  /** Which mail is being rendered. */
  template: EmailTemplateName
  /** The values already substituted into `defaultText`. */
  variables: {
    deviceName?: string
    productName: string
    recipientName?: string
    validityMinutes?: number
  }
}

/**
 * Arguments passed to the `buildEmailHTML` / `buildEmailSubject` callbacks.
 */
export interface MagicLinkEmailArgs {
  /** Application context requested for this login (if contexts are configured). */
  context?: string
  /** Recipient email address. */
  email: string
  /** Language the email is rendered in (a BCP-47 tag). */
  language?: string
  /** The fully-qualified magic link URL. */
  url: string
}

/**
 * Email configuration. Can be set globally (`email`) and overridden per
 * application context (`contexts.<name>.email`).
 */
export interface MagicLinkEmailConfig {
  /**
   * Branding applied to the built-in templates. Ignored when
   * `buildEmailHTML` is used.
   */
  branding?: EmailBrandingConfig
  /**
   * Builds the HTML body of the magic link email.
   * A branded default template is used when omitted.
   */
  buildEmailHTML?: (args: MagicLinkEmailArgs) => Promise<string> | string
  /**
   * The `from` address, e.g. `'My App <noreply@example.com>'`.
   * Falls back to the `EMAIL_FROM_ADDRESS` env var.
   */
  from?: string
  /**
   * Replace single texts of the built-in mails, keyed by language tag. The
   * plugin ships German and English copy; use this to reword it, or to add copy
   * for a language the plugin does not ship (`{ fr: { subject: '…' } }`) without
   * forking the templates. Every key you leave out keeps its built-in text, and
   * a region-specific entry (`'de-AT'`) wins over the language's own entry
   * (`'de'`).
   */
  messages?: Partial<Record<string, EmailMessageOverrides>>
  /**
   * Send a "new passkey added" security notification to the account owner.
   * @default true
   */
  notifyOnPasskeyAdded?: boolean
  /**
   * The email subject. A localized default is used when omitted.
   */
  subject?: ((args: { context?: string }) => string) | string
  /**
   * Called for every text of every mail, after `messages` was applied. Return a
   * string to replace the built-in copy, or `undefined` to keep it. This is the
   * escape hatch for copy that needs a variable the built-in texts do not
   * expose.
   */
  translate?: (args: EmailMessageTranslateArgs) => string | undefined
}

/**
 * Per-application-context configuration. Contexts are entirely optional —
 * configure them when a single Payload instance serves multiple frontends
 * (e.g. a public app, a back-office, a partner portal) that need different
 * login paths or email branding.
 */
export interface ApplicationContextConfig {
  /** Email configuration overrides for this context. */
  email?: MagicLinkEmailConfig
  /**
   * Path of the login page for this context (the magic link points here).
   * @default '/login'
   */
  loginPath?: string
}

/**
 * Arguments passed to the magic link `allowUser` guard.
 */
export interface MagicLinkAllowUserArgs {
  /** Application context requested for this login (if configured). */
  context?: string
  /** The (lowercased) email address that requested a magic link. */
  email: string
  payload: Payload
  req: PayloadRequest
  /**
   * The existing user document, or `null` when no user with this email
   * exists yet.
   */
  user: null | Record<string, unknown>
}

/**
 * Every path that can end in a Payload session, as passed to
 * `access.isAllowed`. Keeping the list explicit makes it possible to write
 * rules like "regular users may use passkeys but no magic link".
 */
export type AccessMethod =
  | 'agent-login'
  | 'magic-link-request'
  | 'magic-link-verify'
  | 'oauth'
  | 'passkey-login'
  | 'passkey-register'
  | 'password-login'
  | 'password-reset'
  | 'refresh'
  | 'unknown'

/**
 * Arguments passed to `access.isAllowed`.
 *
 * `user` is the user document the session would be issued for, hydrated with
 * `depth: 1` by the plugin, so relationship fields (e.g. a `users.roles` →
 * `roles` relationship) arrive as populated documents. It is `null`
 * only for `method: 'password-login'`/`'password-reset'` where Payload has no
 * user yet, and it is a *prospective* document (`{ email }`) when a login would
 * create the account (OAuth / magic link self-registration).
 */
export interface AccessCheckArgs {
  /** Application context requested for this login, when contexts are used. */
  context?: string
  /** The (lowercased) email address of the account that would get a session. */
  email: string
  /** Why access is being decided — see `AccessMethod`. */
  method: AccessMethod
  payload: Payload
  req: PayloadRequest
  /** The user that would receive the session, `null` when none exists. */
  user: null | Record<string, unknown>
}

/**
 * Resolves the role value(s) of a user document.
 *
 * The default resolver handles the common shapes out of the box: a plain
 * string, string arrays, relationship ids and populated relationship documents
 * (from which `id` plus every key listed in `access.roleDocumentKeys` is used —
 * by default `slug` and `id`). Configure `resolveRoles` when roles live behind
 * a relationship that is *not* populated for you — e.g. a `users.roles` →
 * `roles` relationship loaded with `depth: 0`.
 */
export type RoleResolver = (args: {
  email: string
  method: AccessMethod
  payload: Payload
  req: PayloadRequest
  user: Record<string, unknown>
}) => Promise<string[]> | string[]

/**
 * Who is allowed to log in at all.
 *
 * SECURITY DEFAULT: when none of `isAllowed`, `allowedRoles` and
 * `allowedDomains` is configured, every session-issuing path is **denied** and
 * the plugin logs a startup warning. Set `allowAllExistingUsers: true` to
 * deliberately let every existing user of the users collection log in (the
 * behaviour of v0.2.0).
 */
export interface AccessConfig {
  /**
   * Explicit opt-in for "every existing user of the users collection may log
   * in". This is the v0.2.0 behaviour and is only safe when the collection
   * itself is your allowlist.
   * @default false
   */
  allowAllExistingUsers?: boolean
  /**
   * Email domains that may request a magic link or register a passkey, e.g.
   * `['example.com']`. Empty/omitted means: any domain.
   */
  allowedDomains?: string[]
  /**
   * Roles that may log in. Empty/omitted means: no role restriction (subject
   * to `allowAllExistingUsers`).
   */
  allowedRoles?: string[]
  /**
   * Pluggable, asynchronous access rule that is enforced on **every**
   * session-issuing path: magic link request/verify, passkey login, passkey
   * registration, OAuth, password login (`beforeLogin`), password reset and
   * token refresh.
   *
   * It runs in addition to `allowedRoles`/`allowedDomains`/the default policy:
   * when it returns `false` the login is denied. It may be the *only*
   * configured rule — that counts as "an access rule is configured" and
   * satisfies the secure default.
   *
   * The callback must be side-effect free and must never throw for a "deny"
   * decision: a rejected promise is treated as a denial but is also logged as
   * an error.
   */
  isAllowed?: (args: AccessCheckArgs) => boolean | Promise<boolean>
  /**
   * Custom role resolver. Use it when the roles relationship is not populated
   * by the plugin's own reads.
   */
  resolveRoles?: RoleResolver
  /**
   * Clear the user's `sessions` array when their roles, email or application
   * context change, so a lost role also loses the sessions that were issued
   * while it was held. Refresh (Payload's native `/api/users/refresh-token` and
   * the plugin's `/api/auth/refresh`) re-checks the access rules on its own;
   * this hook additionally ends sessions the moment the change is saved,
   * instead of at the next refresh.
   * @default true
   */
  revokeSessionsOnAccessChange?: boolean
  /**
   * Additional user fields whose change also clears the user's `sessions`
   * (on top of the role fields, `email` and `applicationContext`), e.g. a
   * `status` or `active` flag your `isAllowed` rule depends on. Only used while
   * `revokeSessionsOnAccessChange` is on.
   * @default []
   */
  revokeSessionsOnFields?: string[]
  /**
   * Keys read from a *populated* relationship document to derive the role
   * name(s). The document id is always included on top of these keys, so
   * `allowedRoles` may list a role name, a role id, or both. Set this when your
   * roles collection stores the name in a field the default does not cover.
   * @default ['slug', 'id']
   */
  roleDocumentKeys?: string[]
  /**
   * Field(s) on the users collection that hold the role(s). Supports plain
   * strings, `select` fields with `hasMany: true`, relationship ids and
   * populated relationship documents.
   * @default ['role']
   */
  roleFields?: string[]
}

/**
 * Magic link behaviour configuration.
 */
export interface MagicLinkConfig {
  /**
   * Guard executed before a magic link is issued. Return `false` to deny the
   * request (e.g. restrict an admin context to certain roles or email
   * domains). Runs in addition to `access.allowedRoles` / `allowedDomains`.
   * The user always sees the same generic response, so the guard cannot be
   * used for account enumeration.
   */
  allowUser?: (args: MagicLinkAllowUserArgs) => boolean | Promise<boolean>
  /**
   * Create a user when no account exists for the requested email
   * (passwordless self-registration).
   *
   * SECURITY: leave this off unless self-registration is exactly what you
   * want. Turning it on makes the login form a sign-up form, and every new
   * account can reach the admin panel if your users collection grants a role
   * by default.
   * @default false
   */
  autoCreateUsers?: boolean
  /**
   * Resolve the login path for the magic link URL. Takes precedence over
   * `contexts.<name>.loginPath`. Useful for host-based routing setups.
   */
  getLoginPath?: (args: { context?: string; host?: null | string }) => string
  /**
   * Minimum time the request endpoint takes before answering, in milliseconds.
   *
   * The response body is identical for existing, unknown and disallowed
   * addresses, but the allowed path additionally sends an email, which takes
   * measurably longer. This floor flattens that difference for mail providers
   * that answer faster than the floor: the default is deliberately above the
   * 300–1500 ms a transactional provider usually needs. It is a mitigation, not
   * a guarantee — a provider slower than the floor still leaks timing, so send
   * mail through a queue if your threat model includes address enumeration.
   * @default 1200
   */
  minResponseMs?: number
}

/**
 * Account lockout behaviour.
 *
 * Payload locks an account after `maxLoginAttempts` failed **password**
 * attempts (`auth.maxLoginAttempts` / `auth.lockTime`). A passwordless login is
 * not a password guess: a passkey assertion or a single-use magic link proves
 * possession, so an attacker must not be able to lock an account out of every
 * login path by hammering the password endpoint.
 */
export interface AccountLockoutConfig {
  /**
   * Let Payload's lock block passwordless logins (passkey, magic link, OAuth)
   * too. Off by default: a locked account can still log in passwordlessly, and
   * a successful passwordless login clears the lock.
   * @default false
   */
  blockPasswordlessLogins?: boolean
}

/**
 * Payload's own email + password login.
 *
 * Native sessions need Payload's local auth strategy to stay registered (it is
 * what verifies the session JWT, extends it on refresh and removes it on logout),
 * so the plugin cannot switch the strategy off the way `disableLocalStrategy`
 * does. Instead it keeps the strategy and **rejects the password endpoints**:
 * `/api/<users>/login`, `/forgot-password`, `/reset-password` and
 * `/first-register` answer `403` and send no mail, which is exactly what a
 * passwordless-only install of v0.2.0 (`disableLocalStrategy: true`) did.
 */
export interface PasswordLoginConfig {
  /**
   * Allow Payload's email + password login, password reset and first-user
   * registration alongside the passwordless flows.
   *
   * Leave this off unless you deliberately want a password fallback. When
   * enabled, every password login and reset still runs through the access rules
   * (`beforeLogin`), and `forgot-password` is rate limited per address and per IP
   * (`rateLimit.passwordResetPerEmail` / `passwordResetPerIp`) so it cannot be
   * used to mail-bomb an address past the magic link budget.
   * @default false
   */
  enabled?: boolean
}

/**
 * OAuth provider credentials.
 */
export interface OAuthProviderCredentials {
  clientId: string
  clientSecret: string
  /**
   * Per-provider override of {@link OAuthConfig.linkByEmail}. When set, it wins
   * over the global option for this provider only, e.g. to trust e-mail
   * addresses from your own single Microsoft Entra tenant while Google and
   * Facebook stay strict. Falls back to `oauth.linkByEmail` when unset.
   */
  linkByEmail?: boolean
}

/**
 * Microsoft identity platform (Microsoft Entra ID) credentials.
 */
export interface MicrosoftOAuthCredentials extends OAuthProviderCredentials {
  /**
   * Accept B2B guest accounts. Default `false`: guests are rejected with the
   * failure code `guest_not_allowed`. A guest is recognised by the optional ID
   * token claim `acct` (`1`) or by an `idp` claim that names another identity
   * provider/tenant than the issuer. Add `acct` to the ID token: a token with
   * neither claim cannot be classified, is accepted, and a warning is logged.
   */
  allowGuests?: boolean
  /**
   * The directory (tenant) the app is registered in: a tenant ID (GUID) or a
   * verified domain such as `contoso.onmicrosoft.com`. Falls back to
   * `MICROSOFT_OAUTH_TENANT_ID`. The multi-tenant aliases `common`,
   * `organizations` and `consumers` are rejected at startup: they let accounts
   * from any tenant (or personal accounts) reach your callback. Prefer the
   * tenant GUID; only a GUID allows the plugin to pin the token's `tid`.
   */
  tenantId?: string
}

/**
 * OAuth configuration. Google, Facebook and Microsoft (Entra ID) are supported
 * out of the box. Credentials fall back to the `GOOGLE_OAUTH_CLIENT_ID` /
 * `GOOGLE_OAUTH_CLIENT_SECRET` / `FACEBOOK_OAUTH_CLIENT_ID` /
 * `FACEBOOK_OAUTH_CLIENT_SECRET` / `MICROSOFT_OAUTH_CLIENT_ID` /
 * `MICROSOFT_OAUTH_CLIENT_SECRET` / `MICROSOFT_OAUTH_TENANT_ID` env vars.
 */
export interface OAuthConfig {
  /**
   * Guard executed before an OAuth login completes. Return `false` to deny
   * the login. Runs in addition to `access.allowedRoles` / `allowedDomains`.
   *
   * For an auto-created account this guard runs **twice**: first with a
   * prospective user (`{ email }`, no `id`) before the account exists, then
   * again with the created user (which has an `id`) before a session is issued.
   * Tell the calls apart by checking for `user.id`. For existing users it runs
   * once with the stored user.
   *
   * The guard must be side-effect free (no writes, no notifications, no
   * counters): it can be invoked more than once per login, and for a login
   * that is subsequently denied.
   */
  allowUser?: (args: MagicLinkAllowUserArgs) => boolean | Promise<boolean>
  /** Application context assigned to users created via OAuth. */
  applicationContext?: string
  /**
   * Create a user when the provider returns an email that has no account yet.
   * @default false
   */
  autoCreateUsers?: boolean
  /**
   * Let a provider login attach its identity to an **existing** account that has
   * the same (provider-verified) email address.
   *
   * SECURITY: off by default. Trusting `email_verified` is a known account
   * takeover vector — recycled addresses, workspace domains and providers that
   * verify weakly all produce a "verified" email that its current holder does
   * not own at your site. With the default, only identities that are already
   * linked to an account can log in via OAuth; link them from a trusted place
   * (an admin, a migration) or opt in here. Even when enabled, the identity is
   * linked **after** the access rules and `allowUser` accepted the login, never
   * before. Each provider can override this with its own `linkByEmail`.
   * @default false
   */
  linkByEmail?: boolean
  providers?: {
    facebook?: OAuthProviderCredentials
    google?: OAuthProviderCredentials
    microsoft?: MicrosoftOAuthCredentials
  }
}

/**
 * WebAuthn behaviour configuration.
 */
export interface WebAuthnConfig {
  /**
   * Returns `true` when `reqUser` may view/manage passkey credentials of
   * `targetUserId` (e.g. admin support tooling). May be asynchronous. Only a
   * result of exactly `true` grants access. Users can always manage their own
   * credentials; the default denies everything else.
   */
  canManageUser?: (
    reqUser: Record<string, unknown>,
    targetUserId: string,
  ) => boolean | Promise<boolean>
  /**
   * Upper bound of passkeys per user.
   * @default 20
   */
  maxPerUser?: number
  /**
   * Ask the user right after a successful login whether they want to store a
   * passkey for this device. Dismissals are remembered per device (unless the
   * user clears site data).
   * @default true
   */
  promptAfterLogin?: boolean
  /**
   * How long a dismissal of the passkey prompt is honored, in days.
   * @default 30
   */
  promptReminderDays?: number
  /**
   * A passkey is a permanent credential that outlives sessions and logouts, so
   * registering one requires a *recent* authentication: the session that
   * started the ceremony must be younger than this many seconds. A stolen
   * session cookie can therefore not silently add an attacker-controlled
   * passkey later on; the user has to authenticate again.
   *
   * Set to `0` to disable the freshness requirement (not recommended).
   * @default 600 (10 minutes)
   */
  registrationMaxSessionAgeSeconds?: number
  /**
   * WebAuthn user verification requirement. `required` forces a biometric/PIN
   * check for every ceremony, which is what makes a passkey a second factor
   * rather than "something the device has".
   * @default 'required'
   */
  userVerification?: 'preferred' | 'required'
}

/**
 * Dev-only agent/browser auto-login configuration.
 */
export interface AgentLoginConfig {
  /**
   * Hostnames the endpoint responds to.
   * @default ['localhost', '127.0.0.1', '::1']
   */
  allowedHostnames?: string[]
  /**
   * Email of the auto-created agent user.
   * @default 'agent@localhost.dev'
   */
  email?: string
  /**
   * Shared secret required as `?secret=` query param.
   * Falls back to the `AGENT_AUTO_LOGIN_SECRET` env var.
   */
  secret?: string
  /**
   * Extra field values for the auto-created agent user, merged into the created
   * document (`email` and `password` cannot be overridden).
   *
   * Needed whenever `access.allowedRoles` is configured: the agent account must
   * carry a role that passes the access rules, e.g.
   * `userData: { role: 'admin' }` or `userData: { roles: [adminRoleId] }`.
   */
  userData?: Record<string, unknown>
}

/**
 * Fixed-window rate limit rule.
 */
export interface RateLimitRule {
  /** Allowed requests per window. */
  max: number
  /** Window length in seconds. */
  windowSeconds: number
}

/**
 * Database-backed rate limiting. Counters live in a Payload collection with a
 * MongoDB TTL index, so the limit is shared across all serverless instances
 * (unlike in-memory counters, which reset on every cold start).
 */
export interface RateLimitConfig {
  /**
   * Headers consulted for the client IP, in order of trust. Only headers your
   * edge or proxy overwrites are trustworthy — a client can send all of them
   * itself.
   *
   * Defaults to `['x-forwarded-for']` (right-most entry) — the right choice
   * behind a proxy that appends the address it saw (nginx
   * `proxy_add_x_forwarded_for`, most load balancers). The plugin never inspects
   * the environment to guess your platform: on any other topology set this
   * explicitly, e.g. `['x-vercel-forwarded-for']` on Vercel or
   * `['cf-connecting-ip']` behind Cloudflare (see the README examples).
   *
   * Set it to an empty array on a deployment without a sanitizing proxy: every
   * client then shares **one** constant bucket, which is safer than handing an
   * attacker a fresh bucket per request. Requests whose header is missing or
   * not an IP address land in that same shared bucket — the `User-Agent` is
   * never used.
   */
  clientIpHeaders?: string[]
  /** Turn rate limiting off (not recommended in production). @default true */
  enabled?: boolean
  /**
   * Which entry of a comma-separated `x-forwarded-for` to use: the value the
   * closest proxy appended (`'last'`) or the client-claimed first entry
   * (`'first'`). `'last'` is the safe default — with
   * `proxy_add_x_forwarded_for` the right-most entry is the address the proxy
   * actually saw.
   * @default 'last'
   */
  forwardedForIndex?: 'first' | 'last'
  /**
   * Magic link requests per email address. Counted **only for requests that
   * would send a link**, so an attacker cannot exhaust the bucket of an
   * unknown or disallowed address; requests that hit the limit still receive
   * the same generic response (never a 429, which would be an existence
   * oracle) and no further mail is sent. Links that were already sent stay
   * valid until their original expiry — the limit never revives or extends a
   * link. The per-IP rule stays the hard backstop.
   * @default { max: 3, windowSeconds: 900 }
   */
  magicLinkRequestPerEmail?: RateLimitRule
  /**
   * Magic link requests per client IP.
   * @default { max: 10, windowSeconds: 900 }
   */
  magicLinkRequestPerIp?: RateLimitRule
  /**
   * Magic link verification attempts per client IP.
   * @default { max: 30, windowSeconds: 900 }
   */
  magicLinkVerifyPerIp?: RateLimitRule
  /**
   * Passkey authentication (login) verifications per client IP.
   * @default { max: 30, windowSeconds: 60 }
   */
  passkeyAuthenticatePerIp?: RateLimitRule
  /**
   * Passkey authentication challenge creations per client IP. This is a global
   * backstop for the only unauthenticated challenge endpoint.
   * @default { max: 60, windowSeconds: 60 }
   */
  passkeyOptionsPerIp?: RateLimitRule
  /**
   * Passkey registrations per user.
   * @default { max: 10, windowSeconds: 3600 }
   */
  passkeyRegisterPerUser?: RateLimitRule
  /**
   * Payload's own `forgot-password` requests per email address (only relevant
   * when `passwordLogin.enabled` is `true`). Every request counts, whether or
   * not the address exists, so the limit cannot be used to probe for accounts;
   * a request over the limit is rejected before any mail is sent.
   * @default { max: 3, windowSeconds: 900 }
   */
  passwordResetPerEmail?: RateLimitRule
  /**
   * Payload's own `forgot-password` requests per client IP (only relevant when
   * `passwordLogin.enabled` is `true`).
   * @default { max: 10, windowSeconds: 900 }
   */
  passwordResetPerIp?: RateLimitRule
}

/**
 * Token configuration options.
 */
export interface TokenConfig {
  /**
   * Lifetime of the Payload auth JWT and of the user's session entry, in
   * seconds. Payload's `auth.tokenExpiration`.
   * @default 7200 (2 hours)
   */
  accessTokenLifetime?: number
  /**
   * Magic link validity in seconds.
   * @default 900 (15 minutes)
   */
  magicLinkValidity?: number
}

/**
 * Admin panel UI configuration. The plugin ships React components for the
 * Payload admin (magic link login form, passkey/OAuth login buttons, passkey
 * management, and the "add a passkey?" prompt) and injects them
 * automatically. Set `enabled: false` to opt out and wire your own.
 */
export interface AdminUIConfig {
  /**
   * Application context used by the admin login components (magic link
   * request + OAuth initiate). Defaults to `defaultContext`.
   */
  context?: string
  /**
   * Inject the admin login components, passkey management field and prompt.
   * @default true
   */
  enabled?: boolean
  /**
   * OAuth providers to show login buttons for. Defaults to the providers
   * that are actually configured (options or env vars).
   */
  oauthProviders?: string[]
  /**
   * Inject the passkey management UI field into the users collection.
   * Defaults to `enableWebAuthn`.
   */
  passkeyManagementField?: boolean
  /**
   * Where the admin login components redirect after a successful login.
   * Defaults to the admin route of the Payload config (usually `/admin`).
   */
  redirectPath?: string
}

/**
 * Configuration options for the payload-auth-pwless plugin.
 */
export interface PayloadAuthPluginConfig {
  /** Who may log in (role/domain allowlist + `isAllowed` callback). */
  access?: AccessConfig
  /** Password-based account lockout behaviour (passkey/magic link are exempt). */
  accountLockout?: AccountLockoutConfig
  /** Admin panel UI (login components + passkey management field). */
  adminUI?: AdminUIConfig
  /** Dev-only agent auto-login configuration. */
  agentLogin?: AgentLoginConfig
  /**
   * Allowed origins for WebAuthn operations (multi-host setups).
   * Falls back to `[serverURL]`.
   */
  allowedOrigins?: string[]
  /**
   * Slug of the collection that stores single-use WebAuthn challenges.
   * @default 'webauthn-challenges'
   */
  challengesCollectionSlug?: string
  /**
   * Optional application contexts. When configured, an
   * `applicationContext` select field is added to the users collection and
   * login paths / email branding can vary per context.
   */
  contexts?: Record<string, ApplicationContextConfig>
  /**
   * Auth cookie configuration.
   */
  cookies?: {
    /**
     * Mark auth cookies as `Secure`. Defaults to `true` when `serverURL`
     * uses https, `false` otherwise (NOT NODE_ENV-based — `next start`
     * forces NODE_ENV=production even on plain-http localhost).
     */
    secure?: boolean
  }
  /**
   * The context assigned to auto-created users when none is requested.
   * Defaults to the first key of `contexts`.
   */
  defaultContext?: string
  /** Global email configuration (branding, from, subject). */
  email?: MagicLinkEmailConfig
  /**
   * Enable the agent auto-login endpoint for local development testing.
   * When enabled, `/api/auth/agent-login` is registered. The endpoint only
   * responds to localhost hosts and requires a shared secret.
   * @default false
   */
  enableAgentLogin?: boolean
  /**
   * Whether to enable magic link email login.
   * @default true
   */
  enableMagicLink?: boolean
  /**
   * Whether to enable OAuth social login.
   *
   * SECURITY: OAuth is off by default because it is the easiest way to end up
   * with accounts nobody provisioned. When enabled, `oauth.autoCreateUsers`
   * stays `false` unless you turn it on explicitly.
   * @default false
   */
  enableOAuth?: boolean
  /**
   * Register a `/api/auth/onboarding` endpoint plus `firstName` /
   * `lastName` / `onboardingComplete` user fields for profile completion
   * after first login.
   * @default true
   */
  enableOnboarding?: boolean
  /**
   * Whether to enable WebAuthn/passkey support.
   * @default true
   */
  enableWebAuthn?: boolean
  /** Magic link behaviour configuration. */
  magicLink?: MagicLinkConfig
  /**
   * Slug of the collection that stores hashed, single-use magic link tokens.
   * @default 'magic-link-tokens'
   */
  magicLinkTokensCollectionSlug?: string
  /** OAuth configuration. */
  oauth?: OAuthConfig
  /**
   * Onboarding redirect configuration. Only relevant when
   * `enableOnboarding` is on.
   */
  onboarding?: {
    /**
     * Path of the frontend onboarding UI (static, or resolved per
     * context/host). When set, users with incomplete profiles are
     * redirected to `<path>?step=onboarding` after OAuth login.
     * When omitted, the login honors `returnUrl` (falling back to the
     * Payload admin route) — safe default for apps without a dedicated
     * onboarding page.
     */
    path?: ((args: { context?: string; host?: null | string }) => string) | string
  }
  /**
   * Payload's own email + password login, password reset and first-user
   * registration (off by default). See `PasswordLoginConfig`.
   */
  passwordLogin?: PasswordLoginConfig
  /**
   * Database-backed rate limiting configuration.
   */
  rateLimit?: RateLimitConfig
  /**
   * Slug of the collection that stores rate limit counters.
   * @default 'auth-rate-limits'
   */
  rateLimitCollectionSlug?: string
  /**
   * WebAuthn Relying Party ID (typically the domain without port), e.g.
   * `'example.com'` or `'www.example.com'`.
   *
   * When set, this value **wins over the request hostname**: the plugin only
   * serves ceremonies for origins whose host is the rpID or a subdomain of it
   * (so `rpID: 'example.com'` accepts both the apex and `www`) and never derives
   * the rpID from `Host` again. When omitted, the rpID is derived from the
   * allowlisted request origin, falling back to `serverURL` — with a warning in
   * production, where that fallback is not what you want.
   */
  rpID?: string
  /**
   * WebAuthn Relying Party name shown to users during passkey registration.
   * @default 'Payload'
   */
  rpName?: string
  /**
   * The URL of the application, used for OAuth callbacks and magic link
   * URLs. Falls back to the `NEXT_PUBLIC_SERVER_URL` env var. In production
   * (`NODE_ENV=production`) an explicit `serverURL` (option or env var) is
   * **required**: the plugin throws at startup instead of silently falling
   * back to `http://localhost:3000`, which would produce non-Secure cookies,
   * localhost magic link URLs and a localhost WebAuthn rpID.
   */
  serverURL?: string
  /** Token configuration options. */
  tokens?: TokenConfig
  /**
   * Slug of the (existing) users collection the plugin extends.
   * @default 'users'
   */
  usersCollectionSlug?: string
  /** WebAuthn behaviour configuration. */
  webauthn?: WebAuthnConfig
  /**
   * Slug of the WebAuthn credentials collection the plugin creates.
   * @default 'webauthn-credentials'
   */
  webauthnCollectionSlug?: string
}

/**
 * Resolved token configuration with all defaults applied.
 */
export interface ResolvedTokenConfig {
  accessTokenLifetime: number
  magicLinkValidity: number
}

/**
 * Resolved plugin options with all defaults applied.
 */
export interface ResolvedAuthPluginOptions {
  access: {
    allowAllExistingUsers: boolean
    allowedDomains: string[]
    allowedRoles: string[]
    isAllowed: AccessConfig['isAllowed']
    resolveRoles: AccessConfig['resolveRoles']
    revokeSessionsOnAccessChange: boolean
    revokeSessionsOnFields: string[]
    roleDocumentKeys: string[]
    roleFields: string[]
  }
  accountLockout: Required<AccountLockoutConfig>
  /**
   * The Payload admin route, used as the default post-login redirect.
   * Resolved from the Payload config's `routes.admin` by the plugin.
   * @default '/admin'
   */
  adminRoute: string
  adminUI: {
    context: string | undefined
    enabled: boolean
    oauthProviders: string[]
    passkeyManagementField: boolean
    /** `undefined` means: derive from the Payload config's admin route. */
    redirectPath: string | undefined
  }
  agentLogin: Pick<AgentLoginConfig, 'secret' | 'userData'> &
    Required<Pick<AgentLoginConfig, 'allowedHostnames' | 'email'>>
  allowedOrigins: string[]
  /**
   * Payload's API route prefix, as configured in `routes.api`. Used for cookie
   * paths, OAuth callback URLs and the URLs the admin components call.
   * Resolved from the Payload config by the plugin.
   * @default '/api'
   */
  apiRoute: string
  challengesSlug: string
  challengeTtlSeconds: number
  /**
   * What the admin components prefix their requests with: Payload's
   * `serverURL` plus `routes.api`. Resolved from the Payload config by the
   * plugin.
   * @default '/api'
   */
  clientApiBase: string
  contexts: Record<string, ApplicationContextConfig>
  /** Whether auth cookies carry the `Secure` attribute. */
  cookieSecure: boolean
  defaultContext: string | undefined
  email: MagicLinkEmailConfig
  enableAgentLogin: boolean
  enableMagicLink: boolean
  enableOAuth: boolean
  enableOnboarding: boolean
  enableWebAuthn: boolean
  magicLink: Pick<MagicLinkConfig, 'allowUser' | 'getLoginPath'> &
    Required<Pick<MagicLinkConfig, 'autoCreateUsers' | 'minResponseMs'>>
  magicLinkTokensSlug: string
  oauth: OAuthConfig & Required<Pick<OAuthConfig, 'autoCreateUsers' | 'linkByEmail'>>
  /**
   * Path of the frontend onboarding UI; `undefined` means no onboarding
   * redirect — `returnUrl` is honored instead.
   */
  onboardingPath:
    ((args: { context?: string; host?: null | string }) => string) | string | undefined
  passwordLogin: Required<PasswordLoginConfig>
  rateLimit: {
    clientIpHeaders: string[]
    /** Whether `clientIpHeaders` was set by the app (as opposed to the default). */
    clientIpHeadersExplicit: boolean
    forwardedForIndex: 'first' | 'last'
    magicLinkRequestPerEmail: RateLimitRule
    magicLinkRequestPerIp: RateLimitRule
    magicLinkVerifyPerIp: RateLimitRule
    passkeyAuthenticatePerIp: RateLimitRule
    passkeyOptionsPerIp: RateLimitRule
    passkeyRegisterPerUser: RateLimitRule
    passwordResetPerEmail: RateLimitRule
    passwordResetPerIp: RateLimitRule
  } & Required<
    Omit<
      RateLimitConfig,
      | 'clientIpHeaders'
      | 'forwardedForIndex'
      | 'magicLinkRequestPerEmail'
      | 'magicLinkRequestPerIp'
      | 'magicLinkVerifyPerIp'
      | 'passkeyAuthenticatePerIp'
      | 'passkeyOptionsPerIp'
      | 'passkeyRegisterPerUser'
      | 'passwordResetPerEmail'
      | 'passwordResetPerIp'
    >
  >
  rateLimitSlug: string
  rpID: string
  /** Whether `rpID` was configured explicitly (it then wins over the host). */
  rpIDExplicit: boolean
  rpName: string
  serverURL: string
  tokens: ResolvedTokenConfig
  usersSlug: string
  webauthn: {
    canManageUser?: (
      reqUser: Record<string, unknown>,
      targetUserId: string,
    ) => boolean | Promise<boolean>
    maxPerUser: number
    promptAfterLogin: boolean
    promptReminderDays: number
    registrationMaxSessionAgeSeconds: number
    userVerification: 'preferred' | 'required'
  }
  webauthnSlug: string
}

/**
 * Default headers consulted for the client IP: the right-most `x-forwarded-for`
 * entry is the address the closest proxy saw. The plugin makes no attempt to
 * detect the hosting platform; deployments with another topology configure
 * `rateLimit.clientIpHeaders` explicitly.
 */
export const DEFAULT_CLIENT_IP_HEADERS = ['x-forwarded-for']

/**
 * Default floor for the magic link request response time. See
 * `MagicLinkConfig.minResponseMs`. Chosen above the 300–1500 ms a
 * transactional mail provider typically needs.
 */
export const DEFAULT_MAGIC_LINK_MIN_RESPONSE_MS = 1200

/**
 * How recent the session behind a passkey *registration* must be. See
 * `WebAuthnConfig.registrationMaxSessionAgeSeconds`.
 */
export const DEFAULT_REGISTRATION_SESSION_MAX_AGE_SECONDS = 10 * 60

/**
 * Default role fields read from the users collection.
 */
export const DEFAULT_ROLE_FIELDS = ['role']

/**
 * Default rate limits. Deliberately conservative: an interactive user never hits
 * these, a scripted client does.
 */
export const DEFAULT_RATE_LIMITS = {
  magicLinkRequestPerEmail: { max: 3, windowSeconds: 15 * 60 },
  magicLinkRequestPerIp: { max: 10, windowSeconds: 15 * 60 },
  magicLinkVerifyPerIp: { max: 30, windowSeconds: 15 * 60 },
  passkeyAuthenticatePerIp: { max: 30, windowSeconds: 60 },
  passkeyOptionsPerIp: { max: 60, windowSeconds: 60 },
  passkeyRegisterPerUser: { max: 10, windowSeconds: 60 * 60 },
  passwordResetPerEmail: { max: 3, windowSeconds: 15 * 60 },
  passwordResetPerIp: { max: 10, windowSeconds: 15 * 60 },
} satisfies Record<string, RateLimitRule>

/**
 * Returns the OAuth providers that have credentials configured, either via
 * plugin options or via the conventional env vars.
 */
export function resolveConfiguredOAuthProviders(oauth: OAuthConfig | undefined): string[] {
  const providers: string[] = []
  if (
    oauth?.providers?.google?.clientId ||
    (process.env.GOOGLE_OAUTH_CLIENT_ID && process.env.GOOGLE_OAUTH_CLIENT_SECRET)
  ) {
    providers.push('google')
  }
  if (
    oauth?.providers?.facebook?.clientId ||
    (process.env.FACEBOOK_OAUTH_CLIENT_ID && process.env.FACEBOOK_OAUTH_CLIENT_SECRET)
  ) {
    providers.push('facebook')
  }
  if (resolveMicrosoftCredentials(oauth)) {
    providers.push('microsoft')
  }
  return providers
}

const MICROSOFT_MULTI_TENANT_ALIASES = ['common', 'consumers', 'organizations']
const TENANT_GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const TENANT_DOMAIN =
  /^(?=.{3,253}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i

/**
 * Checks a Microsoft Entra tenant identifier. Returns the normalised value, or
 * throws for the multi-tenant aliases and anything that is neither a GUID nor
 * a domain name.
 */
export function assertValidMicrosoftTenant(tenantId: string): string {
  const value = tenantId.trim()

  if (MICROSOFT_MULTI_TENANT_ALIASES.includes(value.toLowerCase())) {
    throw new Error(
      `[payload-auth-pwless] oauth.providers.microsoft.tenantId "${value}" is not allowed: ` +
        'multi-tenant endpoints accept accounts from any organization. Use your tenant ID (GUID) ' +
        'or a verified tenant domain.',
    )
  }

  if (!TENANT_GUID.test(value) && !TENANT_DOMAIN.test(value)) {
    throw new Error(
      '[payload-auth-pwless] oauth.providers.microsoft.tenantId must be a tenant ID (GUID) or a ' +
        'verified tenant domain such as "example.onmicrosoft.com".',
    )
  }

  return value
}

/**
 * Resolves the Microsoft credentials from plugin options with env var
 * fallbacks. Returns `null` when the provider is not configured (no client ID
 * or secret). Throws when it is configured with a missing or unsafe tenant.
 */
export function resolveMicrosoftCredentials(
  oauth: OAuthConfig | undefined,
): MicrosoftOAuthCredentials | null {
  const config = oauth?.providers?.microsoft
  const clientId = config?.clientId || process.env.MICROSOFT_OAUTH_CLIENT_ID
  const clientSecret = config?.clientSecret || process.env.MICROSOFT_OAUTH_CLIENT_SECRET

  if (!clientId || !clientSecret) {
    return null
  }

  const tenantId = config?.tenantId || process.env.MICROSOFT_OAUTH_TENANT_ID

  if (!tenantId) {
    throw new Error(
      '[payload-auth-pwless] Microsoft OAuth needs a tenant: set oauth.providers.microsoft.tenantId ' +
        'or MICROSOFT_OAUTH_TENANT_ID (tenant ID GUID or verified domain).',
    )
  }

  return {
    allowGuests: config?.allowGuests === true,
    clientId,
    clientSecret,
    linkByEmail: config?.linkByEmail,
    tenantId: assertValidMicrosoftTenant(tenantId),
  }
}

/**
 * Canonicalises an origin so allowlist comparisons are not defeated by a
 * trailing slash or a default port (`https://example.com/` vs
 * `https://example.com`).
 */
export function normalizeOrigin(origin: string): string {
  try {
    return new URL(origin).origin
  } catch {
    return origin.trim().replace(/\/+$/, '')
  }
}

/**
 * Canonicalises and de-duplicates a list of origins.
 */
export function normalizeOrigins(origins: string[]): string[] {
  const normalized = new Set<string>()

  for (const origin of origins) {
    if (typeof origin !== 'string' || origin.length === 0) {
      continue
    }

    const value = normalizeOrigin(origin)

    if (value.length > 0) {
      normalized.add(value)
    }
  }

  return [...normalized]
}

/**
 * Resolves plugin options by applying defaults.
 *
 * Fails closed on a missing `serverURL` in production: silently defaulting to
 * `http://localhost:3000` would produce non-Secure cookies, magic links
 * pointing at localhost and a WebAuthn rpID of `localhost` — none of which is
 * recoverable at runtime, and all of which look like a working install.
 */
export function resolveOptions(opts: PayloadAuthPluginConfig = {}): ResolvedAuthPluginOptions {
  const configuredServerURL = opts.serverURL || process.env.NEXT_PUBLIC_SERVER_URL

  if (!configuredServerURL && process.env.NODE_ENV === 'production') {
    throw new Error(
      'payload-auth-pwless: `serverURL` (or NEXT_PUBLIC_SERVER_URL) is required in production. ' +
        'Without it the plugin would fall back to http://localhost:3000, which breaks auth ' +
        'cookies, magic link URLs and WebAuthn. Set it to the public origin, e.g. ' +
        'serverURL: "https://www.example.com".',
    )
  }

  const serverURL = configuredServerURL || 'http://localhost:3000'
  const url = new URL(serverURL)

  const contexts = opts.contexts ?? {}
  const contextNames = Object.keys(contexts)

  const enableOAuth = opts.enableOAuth ?? false
  if (enableOAuth) {
    // Fail at startup on a missing or multi-tenant Microsoft tenant.
    resolveMicrosoftCredentials(opts.oauth)
  }
  const enableWebAuthn = opts.enableWebAuthn ?? true
  const defaultContext = opts.defaultContext ?? contextNames[0]

  return {
    access: {
      allowAllExistingUsers: opts.access?.allowAllExistingUsers ?? false,
      allowedDomains: opts.access?.allowedDomains ?? [],
      allowedRoles: opts.access?.allowedRoles ?? [],
      isAllowed: opts.access?.isAllowed,
      resolveRoles: opts.access?.resolveRoles,
      revokeSessionsOnAccessChange: opts.access?.revokeSessionsOnAccessChange ?? true,
      revokeSessionsOnFields: opts.access?.revokeSessionsOnFields ?? [],
      roleDocumentKeys: opts.access?.roleDocumentKeys ?? [...DEFAULT_ROLE_DOCUMENT_KEYS],
      roleFields: opts.access?.roleFields ?? [...DEFAULT_ROLE_FIELDS],
    },
    accountLockout: {
      blockPasswordlessLogins: opts.accountLockout?.blockPasswordlessLogins ?? false,
    },
    // Overridden by the plugin with the Payload config's `routes.admin`.
    adminRoute: '/admin',
    // Overridden by the plugin with the Payload config's `routes.api`.
    adminUI: {
      context: opts.adminUI?.context ?? defaultContext,
      enabled: opts.adminUI?.enabled ?? true,
      oauthProviders:
        opts.adminUI?.oauthProviders ??
        (enableOAuth ? resolveConfiguredOAuthProviders(opts.oauth) : []),
      passkeyManagementField: opts.adminUI?.passkeyManagementField ?? enableWebAuthn,
      redirectPath: opts.adminUI?.redirectPath,
    },
    agentLogin: {
      allowedHostnames: opts.agentLogin?.allowedHostnames ?? ['localhost', '127.0.0.1', '::1'],
      email: opts.agentLogin?.email ?? 'agent@localhost.dev',
      secret: opts.agentLogin?.secret,
      userData: opts.agentLogin?.userData,
    },
    allowedOrigins: normalizeOrigins(opts.allowedOrigins ?? [serverURL]),
    apiRoute: '/api',
    challengesSlug: opts.challengesCollectionSlug ?? DEFAULT_CHALLENGES_COLLECTION_SLUG,
    challengeTtlSeconds: DEFAULT_CHALLENGE_TTL_SECONDS,
    clientApiBase: '/api',
    contexts,
    cookieSecure: opts.cookies?.secure ?? url.protocol === 'https:',
    defaultContext,
    email: opts.email ?? {},
    enableAgentLogin: opts.enableAgentLogin ?? false,
    enableMagicLink: opts.enableMagicLink ?? true,
    enableOAuth,
    enableOnboarding: opts.enableOnboarding ?? true,
    enableWebAuthn,
    magicLink: {
      allowUser: opts.magicLink?.allowUser,
      autoCreateUsers: opts.magicLink?.autoCreateUsers ?? false,
      getLoginPath: opts.magicLink?.getLoginPath,
      minResponseMs: opts.magicLink?.minResponseMs ?? DEFAULT_MAGIC_LINK_MIN_RESPONSE_MS,
    },
    magicLinkTokensSlug:
      opts.magicLinkTokensCollectionSlug ?? DEFAULT_MAGIC_LINK_TOKENS_COLLECTION_SLUG,
    oauth: {
      ...(opts.oauth ?? {}),
      autoCreateUsers: opts.oauth?.autoCreateUsers ?? false,
      linkByEmail: opts.oauth?.linkByEmail ?? false,
    },
    onboardingPath: opts.onboarding?.path,
    passwordLogin: { enabled: opts.passwordLogin?.enabled ?? false },
    rateLimit: {
      clientIpHeaders: opts.rateLimit?.clientIpHeaders ?? [...DEFAULT_CLIENT_IP_HEADERS],
      clientIpHeadersExplicit: opts.rateLimit?.clientIpHeaders !== undefined,
      enabled: opts.rateLimit?.enabled ?? true,
      forwardedForIndex: opts.rateLimit?.forwardedForIndex ?? 'last',
      magicLinkRequestPerEmail:
        opts.rateLimit?.magicLinkRequestPerEmail ?? DEFAULT_RATE_LIMITS.magicLinkRequestPerEmail,
      magicLinkRequestPerIp:
        opts.rateLimit?.magicLinkRequestPerIp ?? DEFAULT_RATE_LIMITS.magicLinkRequestPerIp,
      magicLinkVerifyPerIp:
        opts.rateLimit?.magicLinkVerifyPerIp ?? DEFAULT_RATE_LIMITS.magicLinkVerifyPerIp,
      passkeyAuthenticatePerIp:
        opts.rateLimit?.passkeyAuthenticatePerIp ?? DEFAULT_RATE_LIMITS.passkeyAuthenticatePerIp,
      passkeyOptionsPerIp:
        opts.rateLimit?.passkeyOptionsPerIp ?? DEFAULT_RATE_LIMITS.passkeyOptionsPerIp,
      passkeyRegisterPerUser:
        opts.rateLimit?.passkeyRegisterPerUser ?? DEFAULT_RATE_LIMITS.passkeyRegisterPerUser,
      passwordResetPerEmail:
        opts.rateLimit?.passwordResetPerEmail ?? DEFAULT_RATE_LIMITS.passwordResetPerEmail,
      passwordResetPerIp:
        opts.rateLimit?.passwordResetPerIp ?? DEFAULT_RATE_LIMITS.passwordResetPerIp,
    },
    rateLimitSlug: opts.rateLimitCollectionSlug ?? DEFAULT_RATE_LIMITS_COLLECTION_SLUG,
    // `rpIDExplicit` is what makes the configured rpID win over the request
    // host; the derived value is only a fallback for local/dev installs.
    rpID: opts.rpID || url.hostname,
    rpIDExplicit: Boolean(opts.rpID),
    rpName: opts.rpName ?? 'Payload',
    serverURL,
    tokens: {
      accessTokenLifetime: opts.tokens?.accessTokenLifetime ?? DEFAULT_ACCESS_TOKEN_LIFETIME,
      magicLinkValidity: opts.tokens?.magicLinkValidity ?? DEFAULT_MAGIC_LINK_VALIDITY,
    },
    usersSlug: opts.usersCollectionSlug ?? DEFAULT_USERS_COLLECTION_SLUG,
    webauthn: {
      canManageUser: opts.webauthn?.canManageUser,
      maxPerUser: opts.webauthn?.maxPerUser ?? DEFAULT_MAX_PASSKEYS_PER_USER,
      promptAfterLogin: opts.webauthn?.promptAfterLogin ?? true,
      promptReminderDays: opts.webauthn?.promptReminderDays ?? 30,
      registrationMaxSessionAgeSeconds:
        opts.webauthn?.registrationMaxSessionAgeSeconds ??
        DEFAULT_REGISTRATION_SESSION_MAX_AGE_SECONDS,
      userVerification: opts.webauthn?.userVerification ?? 'required',
    },
    webauthnSlug: opts.webauthnCollectionSlug ?? DEFAULT_WEBAUTHN_COLLECTION_SLUG,
  }
}
