/**
 * @trieb.work/payload-auth-pwless — Passwordless authentication for Payload CMS.
 *
 * WebAuthn/passkeys · magic link email login · OAuth (Google, Facebook) ·
 * refresh-token sessions in HttpOnly cookies.
 *
 * @example
 * ```ts
 * import { authPlugin } from '@trieb.work/payload-auth-pwless'
 *
 * export default buildConfig({
 *   plugins: [
 *     authPlugin({
 *       serverURL: process.env.NEXT_PUBLIC_SERVER_URL,
 *       rpName: 'My App',
 *     }),
 *   ],
 * })
 * ```
 */
export { buildAuthRateLimitsCollection } from './collections/AuthRateLimits'
export { buildMagicLinkTokensCollection } from './collections/MagicLinkTokens'
export { buildSessionsCollection } from './collections/Sessions'
export { buildWebAuthnChallengesCollection } from './collections/WebAuthnChallenges'
export { buildWebAuthnCredentialsCollection } from './collections/WebAuthnCredentials'
export { pluginTranslations, pluginTranslationsFor, resolveLanguage } from './i18n/translations'
export { authPlugin } from './plugin'
export {
  AUTH_STRATEGY_NAME,
  DEFAULT_ACCESS_TOKEN_LIFETIME,
  DEFAULT_CHALLENGE_TTL_SECONDS,
  DEFAULT_CHALLENGES_COLLECTION_SLUG,
  DEFAULT_MAGIC_LINK_TOKENS_COLLECTION_SLUG,
  DEFAULT_MAGIC_LINK_VALIDITY,
  DEFAULT_RATE_LIMITS,
  DEFAULT_RATE_LIMITS_COLLECTION_SLUG,
  DEFAULT_SESSION_LIFETIME,
  DEFAULT_SESSIONS_COLLECTION_SLUG,
  DEFAULT_USERS_COLLECTION_SLUG,
  DEFAULT_WEBAUTHN_COLLECTION_SLUG,
  resolveDefaultClientIpHeaders,
  resolveOptions,
} from './types'
export type {
  AccessCheckArgs,
  AccessConfig,
  AccessMethod,
  AgentLoginConfig,
  ApplicationContextConfig,
  MagicLinkAllowUserArgs,
  MagicLinkConfig,
  MagicLinkEmailArgs,
  MagicLinkEmailConfig,
  OAuthConfig,
  OAuthProviderCredentials,
  PayloadAuthPluginConfig,
  RateLimitConfig,
  RateLimitRule,
  ResolvedAuthPluginOptions,
  ResolvedTokenConfig,
  RoleResolver,
  SessionCleanupConfig,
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
export { buildDefaultMagicLinkEmail } from './utilities/emailTemplates'
export { findSpoofableClientIpHeaders, getClientIp } from './utilities/getClientIp'
export { resolveRequestLanguage } from './utilities/loginGuard'
export { magicLinkTokenLifetime } from './utilities/magicLinkTokens'
export {
  issuePayloadSession,
  revokeAllPayloadSessions,
  revokePayloadSession,
} from './utilities/nativeSession'
export { consumeRateLimit, hashRateLimitKey } from './utilities/rateLimiter'
export {
  buildAuthCookieHeader,
  buildClearCookieHeader,
  cleanupExpiredSessions,
  createSession,
  invalidateAllUserSessions,
  invalidateSession,
} from './utilities/session'
export { checkSessionFreshness, sessionAgeSeconds } from './utilities/sessionFreshness'
export {
  generateDeviceFingerprint,
  generateSecureToken,
  signAccessToken,
  signMagicLinkToken,
  verifyAccessToken,
  verifyMagicLinkToken,
} from './utilities/tokens'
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
