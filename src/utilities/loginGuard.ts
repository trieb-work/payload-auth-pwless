import type { Payload, PayloadRequest } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types'

import { evaluateAccess } from './access'
import { asLoosePayload, type LooseDoc } from './loosePayload'
import { generateUnusablePassword } from './passwords'

export interface LoginUserLookup {
  /** Why a request was rejected. For logs only — never for the HTTP response. */
  reason: 'allowed' | 'created' | 'not-allowed-role' | 'unknown-domain' | 'unknown-user'
  user: LooseDoc | null
}

/**
 * Finds a user by email address. Emails are compared lowercased, matching the
 * `beforeChange` normalization applied by the plugin's email field.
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
    where: { email: { equals: email.toLowerCase().trim() } },
  })

  return result.docs[0] ?? null
}

/**
 * Resolves the user a magic link may be issued for, applying the plugin's
 * access rules.
 *
 * Order of decisions:
 * 1. Existing user (email match) → must pass the role/domain allowlist.
 * 2. Unknown user → rejected, unless `magicLink.autoCreateUsers` is explicitly
 *    enabled *and* the domain allowlist permits the address. New accounts never
 *    inherit a role from this plugin; your users collection decides that, which
 *    is why self-registration is off by default.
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

  const decision = evaluateAccess({ email: normalizedEmail, options, user: existing })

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

  // Domain allowlist still applies to self-registration: it is the only check
  // that can run before the account exists.
  const domainDecision = evaluateAccess({
    email: normalizedEmail,
    options: { access: { ...options.access, allowedRoles: [] } },
    user: { email: normalizedEmail },
  })

  if (!domainDecision.allowed) {
    return { reason: 'unknown-domain', user: null }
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
  })

  return { reason: 'created', user: created }
}

/**
 * Re-checks access for an already identified user (e.g. the owner of a passkey
 * or the user behind a magic link token).
 */
export function isLoginAllowedForUser(args: {
  email: string
  options: ResolvedAuthPluginOptions
  user: LooseDoc | Record<string, unknown> | undefined
}): { allowed: boolean; reason: string } {
  const decision = evaluateAccess({
    email: args.email,
    options: args.options,
    user: args.user,
  })

  return { allowed: decision.allowed, reason: decision.reason }
}

/**
 * Resolves the language an email should be written in: an explicit branding
 * locale wins, then the request language, then English.
 */
export function resolveRequestLanguage(req: PayloadRequest, explicit?: null | string): 'de' | 'en' {
  if (explicit === 'de' || explicit === 'en') {
    return explicit
  }

  const payloadLanguage = (req as { i18n?: { language?: string } }).i18n?.language

  if (payloadLanguage) {
    return payloadLanguage.toLowerCase().startsWith('de') ? 'de' : 'en'
  }

  const acceptLanguage = req.headers?.get?.('accept-language')

  if (acceptLanguage?.toLowerCase().startsWith('de')) {
    return 'de'
  }

  return 'en'
}
