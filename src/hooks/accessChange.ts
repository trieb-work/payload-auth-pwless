import type { CollectionAfterChangeHook } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types.js'

import { revokeAllPayloadSessions } from '../utilities/nativeSession.js'

/**
 * Fields whose change invalidates the sessions that were issued while the old
 * value was in effect. `email` and the role fields decide the access rules, and
 * `applicationContext` decides the app a session belongs to. An app whose
 * `isAllowed` rule reads further fields (a `status` flag, say) lists them in
 * `access.revokeSessionsOnFields`.
 */
function trackedFields(options: ResolvedAuthPluginOptions): string[] {
  return [
    ...new Set([
      'applicationContext',
      'email',
      ...options.access.revokeSessionsOnFields,
      ...options.access.roleFields,
    ]),
  ]
}

/**
 * Normalises a value for comparison: email casing and relationship id/object
 * shapes must not produce a false "changed".
 */
function normalize(value: unknown): unknown {
  if (typeof value === 'string') {
    return value.trim().toLowerCase()
  }

  if (Array.isArray(value)) {
    return value.map(normalize)
  }

  if (value && typeof value === 'object') {
    const doc = value as Record<string, unknown>
    return normalize(doc.id ?? doc.value ?? doc.slug ?? doc.name)
  }

  return value ?? null
}

function isUnchanged(previous: unknown, next: unknown): boolean {
  return JSON.stringify(normalize(previous)) === JSON.stringify(normalize(next))
}

/**
 * Clears a user's `sessions` array when their roles, email or application
 * context change — whoever makes the change, and whether or not the updated
 * document exposes `sessions` to the acting user.
 *
 * Every refresh re-checks the access rules (see `beforeOperation`), but a role
 * that is removed in the admin panel would otherwise leave that user with a
 * valid session until they happen to refresh — a leaked or long-lived token
 * keeps working in the meantime. Emptying the array revokes every device at
 * once, because Payload's JWT strategy rejects any token whose `sid` is no
 * longer present.
 *
 * The session of the admin who performed the change is revoked as well when
 * they edit their own roles; that is intentional (the change must take effect).
 */
export function createRevokeSessionsOnAccessChangeHook(
  options: ResolvedAuthPluginOptions,
): CollectionAfterChangeHook {
  return async ({ data, doc, operation, previousDoc, req }) => {
    if (!options.access.revokeSessionsOnAccessChange || operation !== 'update' || !previousDoc) {
      return doc
    }

    // Compare the incoming patch (`data`) with `previousDoc`, not `doc`: the
    // two documents are read with different filters. `previousDoc` is read with
    // full access, while `doc` has been through `afterRead` for the caller, which
    // drops hidden and read-restricted fields and anything outside `select`. A
    // tracked field missing from `doc` would look "changed" and log the user out
    // although nothing was written. A field that is not in the patch was not
    // written, so it cannot have changed.
    const incoming = (data ?? {}) as Record<string, unknown>
    const changed = trackedFields(options).some(
      (field) =>
        Object.prototype.hasOwnProperty.call(incoming, field) &&
        !isUnchanged((previousDoc as Record<string, unknown>)[field], incoming[field]),
    )

    if (!changed) {
      return doc
    }

    try {
      // Deliberately not conditional on `doc.sessions`: Payload's `sessions`
      // field is only readable by the user it belongs to, so when another user
      // (an admin, a REST client, a Local API call with `overrideAccess: false`)
      // makes the change, the `doc` passed to this hook has no `sessions` at
      // all. Clearing an already empty array is harmless.
      //
      // Raw adapter write: clearing `sessions` must not re-enter the hook chain.
      await revokeAllPayloadSessions({
        payload: req.payload,
        req,
        userId: doc.id,
        usersSlug: options.usersSlug,
      })

      req.payload.logger.info(
        { userId: doc.id },
        'Access-relevant user fields changed — all sessions revoked',
      )
    } catch (error) {
      req.payload.logger.error(
        { err: error, userId: doc.id },
        'Failed to revoke sessions after an access-relevant change',
      )
    }

    return doc
  }
}
