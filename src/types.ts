import type { Payload, PayloadRequest } from 'payload'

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
 * Path the challenge cookie is scoped to. Keeping it narrow means the cookie is
 * not sent with regular admin/api traffic.
 */
export const CHALLENGE_COOKIE_PATH = '/api/auth/webauthn'

/**
 * Supported UI/mail languages shipped by the plugin.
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
   * Language of the email texts. Defaults to the request language
   * (`req.i18n.language`) and falls back to `en`.
   */
  locale?: PluginLanguage
  /** Absolute URL of a logo image shown in the header. */
  logoUrl?: string
  /** Hex color used for the call-to-action button and accents. */
  primaryColor?: string
  /** Product name shown in the header and text. */
  productName?: string
}

/**
 * Arguments passed to the `buildEmailHTML` / `buildEmailSubject` callbacks.
 */
export interface MagicLinkEmailArgs {
  /** Application context requested for this login (if contexts are configured). */
  context?: string
  /** Recipient email address. */
  email: string
  /** Language the email is rendered in. */
  language?: PluginLanguage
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
   * Send a "new passkey added" security notification to the account owner.
   * @default true
   */
  notifyOnPasskeyAdded?: boolean
  /**
   * The email subject. A localized default is used when omitted.
   */
  subject?: ((args: { context?: string }) => string) | string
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
 * Who is allowed to log in at all. Without an allowlist only *existing* users
 * are accepted — this plugin never creates accounts for unknown email
 * addresses unless `magicLink.autoCreateUsers` is explicitly enabled.
 */
export interface AccessConfig {
  /**
   * Email domains that may request a magic link or register a passkey, e.g.
   * `['example.com']`. Empty/omitted means: any domain of an existing user.
   */
  allowedDomains?: string[]
  /**
   * Roles that may log in. The user's role values are read from `roleField`.
   * Empty/omitted means: any existing user (see `AccessConfig` doc above).
   */
  allowedRoles?: string[]
  /**
   * Field on the users collection that holds the role(s). Supports a single
   * `select` field or a `select` field with `hasMany: true`.
   * @default 'role'
   */
  roleField?: string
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
   * that answer faster than the floor. It is a mitigation, not a guarantee: a
   * slow provider still leaks timing, so send mail through a queue if your
   * threat model includes address enumeration.
   * @default 400
   */
  minResponseMs?: number
}

/**
 * OAuth provider credentials.
 */
export interface OAuthProviderCredentials {
  clientId: string
  clientSecret: string
}

/**
 * OAuth configuration. Google and Facebook are supported out of the box.
 * Credentials fall back to the `GOOGLE_OAUTH_CLIENT_ID` /
 * `GOOGLE_OAUTH_CLIENT_SECRET` / `FACEBOOK_OAUTH_CLIENT_ID` /
 * `FACEBOOK_OAUTH_CLIENT_SECRET` env vars.
 */
export interface OAuthConfig {
  /**
   * Guard executed before an OAuth login completes. Return `false` to deny
   * the login. Runs in addition to `access.allowedRoles` / `allowedDomains`.
   */
  allowUser?: (args: MagicLinkAllowUserArgs) => boolean | Promise<boolean>
  /** Application context assigned to users created via OAuth. */
  applicationContext?: string
  /**
   * Create a user when the provider returns an email that has no account yet.
   * @default false
   */
  autoCreateUsers?: boolean
  providers?: {
    facebook?: OAuthProviderCredentials
    google?: OAuthProviderCredentials
  }
}

/**
 * WebAuthn behaviour configuration.
 */
export interface WebAuthnConfig {
  /**
   * Returns `true` when `reqUser` may view/manage passkey credentials of
   * `targetUserId` (e.g. admin support tooling). Users can always manage
   * their own credentials; the default denies everything else.
   */
  canManageUser?: (reqUser: Record<string, unknown>, targetUserId: string) => boolean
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
   * itself. Set this to an empty array on a deployment without a sanitizing
   * proxy: all clients then share one bucket, which is safer than handing an
   * attacker a fresh bucket per request.
   * @default ['x-vercel-forwarded-for', 'cf-connecting-ip', 'x-real-ip', 'x-forwarded-for']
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
   * Magic link requests per email address.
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
  /** Who may log in (role/domain allowlist). */
  access?: AccessConfig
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
   * Database-backed rate limiting configuration.
   */
  rateLimit?: RateLimitConfig
  /**
   * Slug of the collection that stores rate limit counters.
   * @default 'auth-rate-limits'
   */
  rateLimitCollectionSlug?: string
  /**
   * WebAuthn Relying Party ID (typically the domain without port).
   * Falls back to the hostname of `serverURL`.
   */
  rpID?: string
  /**
   * WebAuthn Relying Party name shown to users during passkey registration.
   * @default 'Payload'
   */
  rpName?: string
  /**
   * The URL of the application, used for OAuth callbacks and magic link
   * URLs. Falls back to the `NEXT_PUBLIC_SERVER_URL` env var, then
   * `http://localhost:3000`.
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
  access: Required<AccessConfig>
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
  agentLogin: Pick<AgentLoginConfig, 'secret'> &
    Required<Pick<AgentLoginConfig, 'allowedHostnames' | 'email'>>
  allowedOrigins: string[]
  challengesSlug: string
  challengeTtlSeconds: number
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
  oauth: OAuthConfig & Required<Pick<OAuthConfig, 'autoCreateUsers'>>
  /**
   * Path of the frontend onboarding UI; `undefined` means no onboarding
   * redirect — `returnUrl` is honored instead.
   */
  onboardingPath:
    ((args: { context?: string; host?: null | string }) => string) | string | undefined
  rateLimit: {
    clientIpHeaders: string[]
    forwardedForIndex: 'first' | 'last'
    magicLinkRequestPerEmail: RateLimitRule
    magicLinkRequestPerIp: RateLimitRule
    magicLinkVerifyPerIp: RateLimitRule
    passkeyAuthenticatePerIp: RateLimitRule
    passkeyOptionsPerIp: RateLimitRule
    passkeyRegisterPerUser: RateLimitRule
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
    >
  >
  rateLimitSlug: string
  rpID: string
  rpName: string
  serverURL: string
  tokens: ResolvedTokenConfig
  usersSlug: string
  webauthn: {
    canManageUser?: (reqUser: Record<string, unknown>, targetUserId: string) => boolean
    maxPerUser: number
    promptAfterLogin: boolean
    promptReminderDays: number
    userVerification: 'preferred' | 'required'
  }
  webauthnSlug: string
}

/**
 * Default rate limits. Deliberately conservative: a small staff site never
 * hits these, a scripted client does.
 */
/**
 * Headers consulted for the client IP by default, in order of trust. See
 * `RateLimitConfig.clientIpHeaders`.
 */
export const DEFAULT_CLIENT_IP_HEADERS = [
  'x-vercel-forwarded-for',
  'cf-connecting-ip',
  'x-real-ip',
  'x-forwarded-for',
]

/**
 * Default floor for the magic link request response time. See
 * `MagicLinkConfig.minResponseMs`.
 */
export const DEFAULT_MAGIC_LINK_MIN_RESPONSE_MS = 400

export const DEFAULT_RATE_LIMITS = {
  magicLinkRequestPerEmail: { max: 3, windowSeconds: 15 * 60 },
  magicLinkRequestPerIp: { max: 10, windowSeconds: 15 * 60 },
  magicLinkVerifyPerIp: { max: 30, windowSeconds: 15 * 60 },
  passkeyAuthenticatePerIp: { max: 30, windowSeconds: 60 },
  passkeyOptionsPerIp: { max: 60, windowSeconds: 60 },
  passkeyRegisterPerUser: { max: 10, windowSeconds: 60 * 60 },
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
  return providers
}

/**
 * Resolves plugin options by applying defaults.
 */
export function resolveOptions(opts: PayloadAuthPluginConfig = {}): ResolvedAuthPluginOptions {
  const serverURL = opts.serverURL || process.env.NEXT_PUBLIC_SERVER_URL || 'http://localhost:3000'
  const url = new URL(serverURL)

  const contexts = opts.contexts ?? {}
  const contextNames = Object.keys(contexts)

  const enableOAuth = opts.enableOAuth ?? false
  const enableWebAuthn = opts.enableWebAuthn ?? true
  const defaultContext = opts.defaultContext ?? contextNames[0]

  return {
    access: {
      allowedDomains: opts.access?.allowedDomains ?? [],
      allowedRoles: opts.access?.allowedRoles ?? [],
      roleField: opts.access?.roleField ?? 'role',
    },
    // Overridden by the plugin with the Payload config's `routes.admin`.
    adminRoute: '/admin',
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
    },
    allowedOrigins: opts.allowedOrigins ?? [serverURL],
    challengesSlug: opts.challengesCollectionSlug ?? DEFAULT_CHALLENGES_COLLECTION_SLUG,
    challengeTtlSeconds: DEFAULT_CHALLENGE_TTL_SECONDS,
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
    },
    onboardingPath: opts.onboarding?.path,
    rateLimit: {
      clientIpHeaders: opts.rateLimit?.clientIpHeaders ?? DEFAULT_CLIENT_IP_HEADERS,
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
    },
    rateLimitSlug: opts.rateLimitCollectionSlug ?? DEFAULT_RATE_LIMITS_COLLECTION_SLUG,
    rpID: opts.rpID ?? url.hostname,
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
      userVerification: opts.webauthn?.userVerification ?? 'required',
    },
    webauthnSlug: opts.webauthnCollectionSlug ?? DEFAULT_WEBAUTHN_COLLECTION_SLUG,
  }
}
