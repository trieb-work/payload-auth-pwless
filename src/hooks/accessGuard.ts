import type { CollectionBeforeLoginHook } from 'payload'

import { AuthenticationError } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types'

import { evaluateAccess } from '../utilities/access'

/**
 * Enforces the plugin's access allowlist on **every** login, including the ones
 * the plugin does not own.
 *
 * `access.allowedRoles` / `allowedDomains` gate the magic link, passkey and
 * OAuth flows. Payload keeps its own email+password login and password-reset
 * flow available on the same collection, and neither of those knows about the
 * allowlist — so without this hook an excluded account (say a `viewer`) could
 * request a password reset, set a password and hold a full admin session.
 *
 * Payload runs the `beforeLogin` hooks in `loginOperation`, `resetPassword`
 * (which issues a session after writing the new password) and in this plugin's
 * `issuePayloadSession`, so one hook covers all of them. `resetPassword` runs in
 * a transaction, which means a rejection rolls the new password back.
 *
 * The rejection uses Payload's own `AuthenticationError`, so a callers cannot
 * tell "unknown account" from "account exists but is not allowed".
 */
export function createBeforeLoginAccessGuard(
  options: ResolvedAuthPluginOptions,
): CollectionBeforeLoginHook {
  return ({ req, user }) => {
    if (!user) {
      return user
    }

    const record = user as unknown as Record<string, unknown>
    const email = typeof record.email === 'string' ? record.email : ''

    const decision = evaluateAccess({ email, options, user: record })

    if (!decision.allowed) {
      req.payload.logger.warn(
        { reason: decision.reason, userId: record.id },
        'Login denied by access rules',
      )

      throw new AuthenticationError(req.t)
    }

    return user
  }
}
