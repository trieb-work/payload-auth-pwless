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
  DEFAULT_MAGIC_LINK_TOKENS_COLLECTION_SLUG,
  DEFAULT_MAGIC_LINK_VALIDITY,
  DEFAULT_MAX_PASSKEYS_PER_USER,
  DEFAULT_RATE_LIMITS,
  DEFAULT_RATE_LIMITS_COLLECTION_SLUG,
  DEFAULT_USERS_COLLECTION_SLUG,
  DEFAULT_WEBAUTHN_COLLECTION_SLUG,
  resolveOptions,
} from './types'
export type {
  AccessConfig,
  AgentLoginConfig,
  ApplicationContextConfig,
  EmailBrandingConfig,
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
  SocialAccount,
  TokenConfig,
  WebAuthnConfig,
} from './types'
export { evaluateAccess, extractUserRoles, isEmailDomainAllowed } from './utilities/access'
export { magicLinkCopy, passkeyAddedCopy } from './utilities/emailMessages'
export {
  buildMagicLinkEmail,
  buildPasskeyAddedEmail,
  resolveEmailBranding,
  resolveEmailConfig,
  resolveEmailFrom,
} from './utilities/emailTemplates'
export { getClientIdentifier, getClientIp } from './utilities/getClientIp'
export {
  issuePayloadSession,
  revokeAllPayloadSessions,
  revokePayloadSession,
} from './utilities/nativeSession'
export { consumeRateLimit, hashRateLimitKey } from './utilities/rateLimiter'
export { buildMagicLinkUrl, resolveTrustedOrigin } from './utilities/requestOrigin'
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
export { resolveWebAuthnRP } from './utilities/webauthnRP'
