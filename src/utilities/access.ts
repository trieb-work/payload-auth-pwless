import type { Payload, PayloadRequest } from 'payload'

import type { AccessMethod, ResolvedAuthPluginOptions } from '../types.js'

/**
 * Default keys read from a *populated* relationship document to derive a role
 * name. `id` is always included on top of the configured keys, so
 * `allowedRoles` may list either the role name (`'admin'`) or the role document
 * id.
 */
export const DEFAULT_ROLE_DOCUMENT_KEYS = ['slug', 'id']

/**
 * The result of an access decision. `allowed: false` is never surfaced to the
 * client verbatim — callers answer with a generic response so the allowlist
 * cannot be used to enumerate accounts.
 */
export interface AccessDecision {
  allowed: boolean
  /** Internal audit reason. Never returned to the client. */
  reason:
    | 'allowed'
    | 'custom-rule'
    | 'no-access-rule'
    | 'not-allowed-role'
    | 'unknown-domain'
    | 'unknown-user'
}

/**
 * True when the configuration contains at least one access rule. When it does
 * not, the plugin denies every login path (unless `allowAllExistingUsers` is
 * set) instead of silently letting every existing user in.
 */
export function hasAccessRule(access: ResolvedAuthPluginOptions['access']): boolean {
  return Boolean(
    access.isAllowed || access.allowedRoles.length > 0 || access.allowedDomains.length > 0,
  )
}

/**
 * Normalises one role entry into the strings it can be matched by.
 *
 * Handles the three shapes real Payload apps use:
 * - plain string role values (`'admin'`)
 * - numeric ids (`42`) — e.g. relationship ids with `customIDType: 'number'`
 * - populated relationship documents, e.g. a `users.roles` → `roles`
 *   relationship (`{ id, slug }`) — every configured
 *   `access.roleDocumentKeys` value *and* the id is returned
 *
 * @internal exported for tests
 */
export function normalizeRoleEntry(
  entry: unknown,
  documentKeys: string[] = DEFAULT_ROLE_DOCUMENT_KEYS,
): string[] {
  if (typeof entry === 'string') {
    const value = entry.trim()
    return value.length > 0 ? [value] : []
  }

  if (typeof entry === 'number' && Number.isFinite(entry)) {
    return [String(entry)]
  }

  if (entry && typeof entry === 'object') {
    const doc = entry as Record<string, unknown>
    const values: string[] = []
    // The configured keys first, then `id`, which is always matchable. The order
    // is part of the contract: it is the order the resolved roles are reported
    // in, so it must not drift.
    const keys = documentKeys.includes('id') ? [...documentKeys] : [...documentKeys, 'id']

    for (const key of keys) {
      const value = doc[key]

      if (typeof value === 'string' && value.trim().length > 0) {
        values.push(value.trim())
      } else if (typeof value === 'number' && Number.isFinite(value)) {
        values.push(String(value))
      }
    }

    return values
  }

  return []
}

/**
 * Reads the role value(s) from a user document.
 *
 * Supports a single `select` field, a `hasMany` select (array), a plain text
 * field, relationship ids and populated relationship documents. Multiple
 * fields can be read at once (`roleFields`), which covers apps that migrated
 * from a `role` select to a `roles` relationship. Which keys of a populated
 * relationship document count as the role name is configurable through
 * `access.roleDocumentKeys`.
 */
export function extractUserRoles(
  user: null | Record<string, unknown> | undefined,
  roleFields: string | string[],
  documentKeys: string[] = DEFAULT_ROLE_DOCUMENT_KEYS,
): string[] {
  if (!user) {
    return []
  }

  const fields = Array.isArray(roleFields) ? roleFields : [roleFields]
  const roles: string[] = []

  for (const field of fields) {
    const value = user[field]
    const entries = Array.isArray(value) ? value : [value]

    for (const entry of entries) {
      roles.push(...normalizeRoleEntry(entry, documentKeys))
    }
  }

  return [...new Set(roles)]
}

/**
 * Resolves the roles of a user, honouring `access.resolveRoles`.
 *
 * A custom resolver that throws yields no roles (fail closed) and is logged:
 * a broken resolver must not silently grant access.
 */
export async function resolveUserRoles(args: {
  email: string
  method: AccessMethod
  options: Pick<ResolvedAuthPluginOptions, 'access'>
  payload: Payload
  req: PayloadRequest
  user: Record<string, unknown>
}): Promise<string[]> {
  const { email, method, options, payload, req, user } = args
  const { resolveRoles, roleDocumentKeys, roleFields } = options.access

  if (!resolveRoles) {
    return extractUserRoles(user, roleFields, roleDocumentKeys)
  }

  try {
    const roles = await resolveRoles({ email, method, payload, req, user })

    if (!Array.isArray(roles)) {
      payload.logger.error(
        { method },
        'access.resolveRoles did not return an array — denying access',
      )
      return []
    }

    return [
      ...new Set(
        roles
          .filter((role): role is string => typeof role === 'string')
          .map((role) => role.trim())
          .filter((role) => role.length > 0),
      ),
    ]
  } catch (error) {
    payload.logger.error({ err: error, method }, 'access.resolveRoles threw — denying access')
    return []
  }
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
 * Central access decision for **every** session-issuing path.
 *
 * Evaluation order (all rules *narrow* — none of them can grant access to a
 * user that does not exist):
 * 1. no user document → denied (`unknown-user`)
 * 2. `allowedDomains` → denied (`unknown-domain`) when the domain is not listed
 * 3. `allowedRoles` → denied (`not-allowed-role`) when no resolved role matches
 * 4. `isAllowed` → denied (`custom-rule`) when the callback returns `false`
 * 5. no rule configured at all and `allowAllExistingUsers` not set → denied
 *    (`no-access-rule`)
 *
 * Callers must treat `allowed: false` as "do not reveal anything" and, in
 * particular, must not create an account just because a rule failed.
 */
export async function evaluateAccess(args: {
  context?: string
  email: string
  method: AccessMethod
  options: Pick<ResolvedAuthPluginOptions, 'access'>
  payload: Payload
  req: PayloadRequest
  user: null | Record<string, unknown> | undefined
}): Promise<AccessDecision> {
  const { context, email, method, options, payload, req, user } = args
  const { access } = options

  if (!user) {
    return { allowed: false, reason: 'unknown-user' }
  }

  if (!isEmailDomainAllowed(email, access.allowedDomains)) {
    return { allowed: false, reason: 'unknown-domain' }
  }

  if (access.allowedRoles.length) {
    const roles = await resolveUserRoles({ email, method, options, payload, req, user })
    const hasAllowedRole = roles.some((role) => access.allowedRoles.includes(role))

    if (!hasAllowedRole) {
      return { allowed: false, reason: 'not-allowed-role' }
    }
  }

  if (access.isAllowed) {
    let allowed = false

    try {
      allowed = await access.isAllowed({ context, email, method, payload, req, user })
    } catch (error) {
      payload.logger.error({ err: error, method }, 'access.isAllowed threw — denying access')
      return { allowed: false, reason: 'custom-rule' }
    }

    if (!allowed) {
      return { allowed: false, reason: 'custom-rule' }
    }
  }

  if (!hasAccessRule(access) && !access.allowAllExistingUsers) {
    return { allowed: false, reason: 'no-access-rule' }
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
