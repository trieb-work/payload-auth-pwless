import type { ResolvedAuthPluginOptions } from '../types'

/**
 * The result of an access decision. `allowed: false` is never surfaced to the
 * client verbatim — callers answer with a generic response so the allowlist
 * cannot be used to enumerate accounts.
 */
export interface AccessDecision {
  allowed: boolean
  /** Internal audit reason. Never returned to the client. */
  reason: 'allowed' | 'not-allowed-role' | 'unknown-domain' | 'unknown-user'
}

/**
 * Reads the role value(s) from a user document. Supports a single `select`
 * field, a `hasMany` select (array) and a plain text field.
 */
export function extractUserRoles(
  user: null | Record<string, unknown> | undefined,
  roleField: string,
): string[] {
  if (!user) {
    return []
  }

  const value = user[roleField]

  if (typeof value === 'string') {
    return [value]
  }

  if (Array.isArray(value)) {
    return value.filter((entry): entry is string => typeof entry === 'string')
  }

  return []
}

/**
 * Extracts the domain part of an email address, lowercased.
 */
export function getEmailDomain(email: string): string {
  const at = email.lastIndexOf('@')
  return at === -1 ? '' : (
      email
        .slice(at + 1)
        .toLowerCase()
        .trim()
    )
}

/**
 * Checks an email address against the configured domain allowlist.
 * An empty allowlist accepts every domain.
 */
export function isEmailDomainAllowed(email: string, allowedDomains: string[]): boolean {
  if (!allowedDomains.length) {
    return true
  }

  const domain = getEmailDomain(email)

  return allowedDomains.some((allowed) => {
    const normalized = allowed.toLowerCase().replace(/^@/, '').trim()
    return normalized.length > 0 && domain === normalized
  })
}

/**
 * Central access decision for logins that do not come from a password.
 *
 * `allowedRoles` / `allowedDomains` only ever *narrow* access: they can never
 * grant access to a user that does not exist. Callers must therefore treat
 * `allowed: false` as "do not reveal anything" and, in particular, must not
 * create an account just because the role check failed.
 */
export function evaluateAccess(args: {
  email: string
  options: Pick<ResolvedAuthPluginOptions, 'access'>
  user: null | Record<string, unknown> | undefined
}): AccessDecision {
  const { email, options, user } = args
  const { allowedDomains, allowedRoles, roleField } = options.access

  if (!user) {
    return { allowed: false, reason: 'unknown-user' }
  }

  if (!isEmailDomainAllowed(email, allowedDomains)) {
    return { allowed: false, reason: 'unknown-domain' }
  }

  if (allowedRoles.length) {
    const roles = extractUserRoles(user, roleField)
    const hasAllowedRole = roles.some((role) => allowedRoles.includes(role))

    if (!hasAllowedRole) {
      return { allowed: false, reason: 'not-allowed-role' }
    }
  }

  return { allowed: true, reason: 'allowed' }
}

/**
 * True when the authenticated request belongs to the plugin's users
 * collection.
 *
 * Payload authenticates *all* auth collections through one strategy list, so
 * `req.user` can be a document from another collection. With default ObjectIds
 * an id can never collide, but an app using `customIDType: 'number'` can have a
 * `customers` document with the same numeric id as a users document — trusting
 * `req.user.id` without checking the collection would then attach a credential
 * to the wrong account. Payload always sets `user.collection` on an
 * authenticated user, so the check is strict.
 */
export function isSessionUserForCollection(
  reqUser: unknown,
  usersSlug: string,
): reqUser is Record<string, unknown> {
  if (!reqUser || typeof reqUser !== 'object') {
    return false
  }

  return (reqUser as { collection?: unknown }).collection === usersSlug
}
