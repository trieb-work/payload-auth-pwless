import type { Payload, PayloadRequest } from 'payload'

import type { AccessMethod, ResolvedAuthPluginOptions } from '../types.js'

import { evaluateAccess } from './access.js'
import { asLoosePayload, type LooseDoc } from './loosePayload.js'
import { generateUnusablePassword } from './passwords.js'

export interface LoginUserLookup {
  /** Why a request was rejected. For logs only — never for the HTTP response. */
  reason:
    | 'allowed'
    | 'created'
    | 'custom-rule'
    | 'no-access-rule'
    | 'not-allowed-role'
    | 'unknown-domain'
    | 'unknown-user'
  user: LooseDoc | null
}

/**
 * Finds a user by email address. Emails are compared lowercased, matching the
 * `beforeChange` normalization applied by the plugin's email field.
 *
 * `depth: 1` is deliberate: it populates relationship fields such as a
 * `users.roles` → `roles` relationship, so the access rules can match the role
 * documents instead of raw ids.
 */
export async function findUserByEmail(args: {
  email: string
  payload: Payload
  usersSlug: string
}): Promise<LooseDoc | null> {
  const { email, payload, usersSlug } = args

  const result = await asLoosePayload(payload).find({
    collection: usersSlug,
    depth: 1,
    limit: 1,
    // The plugin evaluates its own access rules on the result; the app's `users`
    // read access must not hide existing accounts from this anonymous lookup.
    // Payload's Local API already defaults to `true`; it is explicit so the
    // lookup cannot start depending on a changed default or a passed `user`.
    overrideAccess: true,
    where: { email: { equals: email.toLowerCase().trim() } },
  })

  return result.docs[0] ?? null
}

/**
 * Loads a user for an access decision with relationships populated.
 *
 * `overrideAccess: true` is required: the plugin evaluates *its own* rules at
 * this point, and the app's collection access (commonly `read: authenticated`)
 * would otherwise make the read fail for an anonymous login. Only the fields
 * the rules need are used.
 */
export async function loadUserForAccessCheck(args: {
  payload: Payload
  req: PayloadRequest
  userId: number | string
  usersSlug: string
}): Promise<LooseDoc | null> {
  const { payload, req, userId, usersSlug } = args

  try {
    return await asLoosePayload(payload).findByID({
      id: userId,
      collection: usersSlug,
      depth: 1,
      overrideAccess: true,
      req,
    })
  } catch {
    return null
  }
}

/**
 * Resolves the user a magic link may be issued for, applying the plugin's
 * access rules (including the pluggable `access.isAllowed`).
 *
 * Order of decisions:
 * 1. Existing user (email match) → must pass the access rules and
 *    `magicLink.allowUser`.
 * 2. Unknown user → rejected, unless `magicLink.autoCreateUsers` is explicitly
 *    enabled *and* the access rules permit a prospective account with that
 *    address. New accounts never inherit a role from this plugin, so when
 *    `allowedRoles` is configured a self-registered account is denied by
 *    design; your users collection decides roles, which is why
 *    self-registration is off by default.
 */
export async function resolveMagicLinkUser(args: {
  context?: string
  email: string
  options: ResolvedAuthPluginOptions
  payload: Payload
  req: PayloadRequest
}): Promise<LoginUserLookup> {
  const { context, email, options, payload, req } = args
  const normalizedEmail = email.toLowerCase().trim()

  const existing = await findUserByEmail({
    email: normalizedEmail,
    payload,
    usersSlug: options.usersSlug,
  })

  const decision = await evaluateAccess({
    context,
    email: normalizedEmail,
    method: 'magic-link-request',
    options,
    payload,
    req,
    user: existing,
  })

  if (existing) {
    if (!decision.allowed) {
      return { reason: decision.reason, user: existing }
    }

    if (options.magicLink.allowUser) {
      const allowed = await options.magicLink.allowUser({
        context,
        email: normalizedEmail,
        payload,
        req,
        user: existing as Record<string, unknown>,
      })

      if (!allowed) {
        return { reason: 'not-allowed-role', user: existing }
      }
    }

    return { reason: 'allowed', user: existing }
  }

  if (!options.magicLink.autoCreateUsers) {
    return { reason: 'unknown-user', user: null }
  }

  // The same rules run for the *prospective* account: only the email is known
  // at this point, so a rule that needs a role (or `isAllowed`) simply denies
  // the creation, which is the safe outcome.
  const prospectiveDecision = await evaluateAccess({
    context,
    email: normalizedEmail,
    method: 'magic-link-request',
    options,
    payload,
    req,
    user: { email: normalizedEmail },
  })

  if (!prospectiveDecision.allowed) {
    return { reason: prospectiveDecision.reason, user: null }
  }

  const data: Record<string, unknown> = {
    email: normalizedEmail,
    // Payload requires a password while the local strategy is enabled; this one
    // is random and never disclosed, so the account stays passwordless.
    password: generateUnusablePassword(),
  }
  const contextName = context || options.defaultContext

  if (Object.keys(options.contexts).length > 0 && contextName) {
    data.applicationContext = contextName
  }

  const created = await asLoosePayload(payload).create({
    collection: options.usersSlug,
    data,
    // The plugin has already decided (`autoCreateUsers` plus the access rules
    // for the prospective account); the app's `users` create access was written
    // for its own UI. Explicit, see `findUserByEmail`.
    overrideAccess: true,
  })

  return { reason: 'created', user: created }
}

/**
 * Re-checks access for an already identified user (e.g. the owner of a passkey,
 * the user behind a magic link token, or the session behind a token refresh).
 */
export async function isLoginAllowedForUser(args: {
  context?: string
  email: string
  method: AccessMethod
  options: ResolvedAuthPluginOptions
  payload: Payload
  req: PayloadRequest
  user: LooseDoc | Record<string, unknown> | undefined
}): Promise<{ allowed: boolean; reason: string }> {
  const decision = await evaluateAccess({
    context: args.context,
    email: args.email,
    method: args.method,
    options: args.options,
    payload: args.payload,
    req: args.req,
    user: args.user,
  })

  return { allowed: decision.allowed, reason: decision.reason }
}

/**
 * Reduces an `Accept-Language`-style value to a BCP-47 tag, or `null` when it
 * carries no language at all (`'*'`, an empty header, a q-value only).
 */
function normalizeLanguageTag(value: null | string | undefined): null | string {
  if (typeof value !== 'string') {
    return null
  }

  const match = /^[a-z]{2,3}(?:-[a-z0-9]{2,8})*$/i.exec(value.split(';')[0].trim())

  return match ? match[0].toLowerCase() : null
}

/**
 * Resolves the language an email should be written in, as a BCP-47 tag: an
 * explicit branding locale wins, then the request language, then the primary
 * tag of `Accept-Language`, then English.
 *
 * The tag is deliberately *not* clamped to the languages the plugin ships copy
 * for. The built-in texts are German for `de*` and English for everything else,
 * and `email.messages` / `email.translate` let an app add copy for any language
 * it serves without forking the templates.
 */
export function resolveRequestLanguage(req: PayloadRequest, explicit?: null | string): string {
  const explicitTag = normalizeLanguageTag(explicit)

  if (explicitTag) {
    return explicitTag
  }

  const payloadLanguage = normalizeLanguageTag(
    (req as { i18n?: { language?: string } }).i18n?.language,
  )

  if (payloadLanguage) {
    return payloadLanguage
  }

  const acceptLanguage = normalizeLanguageTag(req.headers?.get?.('accept-language')?.split(',')[0])

  return acceptLanguage ?? 'en'
}
