/**
 * @trieb.work/payload-auth-pwless — Passwordless authentication for Payload CMS.
 *
 * WebAuthn/passkeys · magic link email login · optional OAuth (Google,
 * Facebook) · Payload-native JWT sessions with an HttpOnly cookie ·
 * German/English admin UI and emails.
 *
 * @example
 * ```ts
 * import { authPlugin } from '@trieb.work/payload-auth-pwless'
 *
 * export default buildConfig({
 *   plugins: [
 *     authPlugin({
 *       serverURL: process.env.NEXT_PUBLIC_SERVER_URL,
 *       rpID: 'example.com',
 *       rpName: 'My App',
 *       access: { allowedRoles: ['admin', 'editor'] },
 *     }),
 *   ],
 * })
 * ```
 */
export { buildAuthRateLimitsCollection } from './collections/AuthRateLimits'
export { buildMagicLinkTokensCollection } from './collections/MagicLinkTokens'
export { buildWebAuthnChallengesCollection } from './collections/WebAuthnChallenges'
export { buildWebAuthnCredentialsCollection } from './collections/WebAuthnCredentials'
export { pluginTranslations, pluginTranslationsFor, resolveLanguage } from './i18n/translations'
export { authPlugin } from './plugin'
export {
  CHALLENGE_COOKIE_NAME,
  CHALLENGE_COOKIE_PATH,
  DEFAULT_ACCESS_TOKEN_LIFETIME,
  DEFAULT_CHALLENGE_TTL_SECONDS,
  DEFAULT_CHALLENGES_COLLECTION_SLUG,
  DEFAULT_CLIENT_IP_HEADERS,
  DEFAULT_MAGIC_LINK_MIN_RESPONSE_MS,
  DEFAULT_MAGIC_LINK_TOKENS_COLLECTION_SLUG,
  DEFAULT_MAGIC_LINK_VALIDITY,
  DEFAULT_MAX_PASSKEYS_PER_USER,
  DEFAULT_RATE_LIMITS,
  DEFAULT_RATE_LIMITS_COLLECTION_SLUG,
  DEFAULT_REGISTRATION_SESSION_MAX_AGE_SECONDS,
  DEFAULT_ROLE_FIELDS,
  DEFAULT_USERS_COLLECTION_SLUG,
  DEFAULT_WEBAUTHN_COLLECTION_SLUG,
  MAGIC_LINK_TOKEN_MAX_LIFETIME_MULTIPLIER,
  normalizeOrigin,
  normalizeOrigins,
  resolveDefaultClientIpHeaders,
  resolveOptions,
} from './types'
export type {
  AccessCheckArgs,
  AccessConfig,
  AccessMethod,
  AccountLockoutConfig,
  AgentLoginConfig,
  ApplicationContextConfig,
  EmailBrandingConfig,
  EmailMessageKey,
  EmailMessageOverrides,
  EmailMessageTranslateArgs,
  EmailTemplateName,
  MagicLinkAllowUserArgs,
  MagicLinkConfig,
  MagicLinkEmailArgs,
  MagicLinkEmailConfig,
  OAuthConfig,
  OAuthProviderCredentials,
  PayloadAuthPluginConfig,
  PluginLanguage,
  RateLimitConfig,
  RateLimitRule,
  ResolvedAuthPluginOptions,
  ResolvedTokenConfig,
  RoleResolver,
  SocialAccount,
  TokenConfig,
  WebAuthnConfig,
} from './types'
export {
  DEFAULT_ROLE_DOCUMENT_KEYS,
  evaluateAccess,
  extractUserRoles,
  hasAccessRule,
  isEmailDomainAllowed,
  resolveUserRoles,
} from './utilities/access'
export { cleanupExpiredAuthRecords } from './utilities/cleanupAuthRecords'
export type { EmailCopy, EmailTexts } from './utilities/emailMessages'
export { magicLinkCopy, passkeyAddedCopy } from './utilities/emailMessages'
export {
  buildMagicLinkEmail,
  buildPasskeyAddedEmail,
  resolveEmailBranding,
  resolveEmailConfig,
  resolveEmailFrom,
} from './utilities/emailTemplates'
export {
  findSpoofableClientIpHeaders,
  getClientIdentifier,
  getClientIp,
} from './utilities/getClientIp'
export { resolveRequestLanguage } from './utilities/loginGuard'
export { magicLinkTokenLifetime } from './utilities/magicLinkTokens'
export {
  issuePayloadSession,
  revokeAllPayloadSessions,
  revokePayloadSession,
} from './utilities/nativeSession'
export { consumeRateLimit, hashRateLimitKey } from './utilities/rateLimiter'
export { buildMagicLinkUrl, resolveTrustedOrigin } from './utilities/requestOrigin'
export { checkSessionFreshness, sessionAgeSeconds } from './utilities/sessionFreshness'
export { hashToken, signMagicLinkToken, verifyMagicLinkToken } from './utilities/tokens'
export { ensureTtlIndexes } from './utilities/ttlIndexes'
export { consumeChallenge, createChallenge } from './utilities/webauthnChallenges'
export {
  fromBase64Url,
  isExpectedPasskeyUserHandle,
  isPasskeyCounterRegression,
  sanitizePasskeyName,
  toBase64Url,
  toWebAuthnUserHandle,
} from './utilities/webauthnHelpers'
export {
  findRpIDOriginMismatches,
  isHostWithinRpID,
  resolveWebAuthnRP,
} from './utilities/webauthnRP'
