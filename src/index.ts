/**
 * @trieb.work/payload-auth-pwless — Passwordless authentication for Payload CMS.
 *
 * WebAuthn/passkeys · magic link email login · optional OAuth (Google,
 * Facebook, Microsoft Entra ID) · Payload-native JWT sessions with an HttpOnly cookie ·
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
export { buildAuthRateLimitsCollection } from './collections/AuthRateLimits.js'
export { buildMagicLinkTokensCollection } from './collections/MagicLinkTokens.js'
export { buildWebAuthnChallengesCollection } from './collections/WebAuthnChallenges.js'
export { buildWebAuthnCredentialsCollection } from './collections/WebAuthnCredentials.js'
export { pluginTranslations, pluginTranslationsFor, resolveLanguage } from './i18n/translations.js'
export { authPlugin } from './plugin.js'
export {
  CHALLENGE_COOKIE_NAME,
  challengeCookiePath,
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
  normalizeOrigin,
  normalizeOrigins,
  resolveOptions,
} from './types.js'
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
  MicrosoftOAuthCredentials,
  OAuthConfig,
  OAuthProviderCredentials,
  PasswordLoginConfig,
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
} from './types.js'
export {
  DEFAULT_ROLE_DOCUMENT_KEYS,
  evaluateAccess,
  extractUserRoles,
  hasAccessRule,
  isEmailDomainAllowed,
  resolveUserRoles,
} from './utilities/access.js'
export { cleanupExpiredAuthRecords } from './utilities/cleanupAuthRecords.js'
export type { EmailCopy, EmailTexts } from './utilities/emailMessages.js'
export { magicLinkCopy, passkeyAddedCopy } from './utilities/emailMessages.js'
export {
  buildMagicLinkEmail,
  buildPasskeyAddedEmail,
  resolveEmailBranding,
  resolveEmailConfig,
  resolveEmailFrom,
} from './utilities/emailTemplates.js'
export { getClientIdentifier, getClientIp } from './utilities/getClientIp.js'
export { resolveRequestLanguage } from './utilities/loginGuard.js'
export {
  issuePayloadSession,
  revokeAllPayloadSessions,
  revokePayloadSession,
} from './utilities/nativeSession.js'
export { generateUnusablePassword } from './utilities/passwords.js'
