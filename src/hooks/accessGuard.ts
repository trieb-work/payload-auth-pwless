import type { CollectionBeforeLoginHook, PayloadRequest } from 'payload'

import { AuthenticationError } from 'payload'

import type { AccessMethod, ResolvedAuthPluginOptions } from '../types.js'

import { evaluateAccess } from '../utilities/access.js'
import { loadUserForAccessCheck } from '../utilities/loginGuard.js'

/**
 * Request-context key used by the plugin's own flows to tell the guard which
 * path issued the session (magic link, passkey, OAuth, …). `req.context` is
 * passed to `beforeLogin` hooks by Payload, so this survives into the hook.
 */
export const LOGIN_METHOD_CONTEXT_KEY = 'pwlessAuthMethod'

/**
 * Marks the current request as a session issuance of the given login path.
 */
export function markLoginMethod(req: PayloadRequest, method: AccessMethod): void {
  req.context = { ...(req.context ?? {}), [LOGIN_METHOD_CONTEXT_KEY]: method }
}

/**
 * Determines which login path is being processed.
 *
 * The plugin's own flows tag the request context; everything else is Payload's
 * own API, and the path distinguishes the door the request came through
 * (`/api/users/login`, `/api/users/forgot-password`, …).
 */
export function detectAccessMethod(
  req: PayloadRequest | undefined,
  context?: null | Record<string, unknown>,
): AccessMethod {
  const tagged = context?.[LOGIN_METHOD_CONTEXT_KEY]

  if (typeof tagged === 'string' && tagged.length > 0) {
    return tagged as AccessMethod
  }

  const path = `${(req as { path?: string } | undefined)?.path ?? ''} ${req?.url ?? ''}`

  if (path.includes('forgot-password') || path.includes('reset-password')) {
    return 'password-reset'
  }

  if (path.includes('refresh-token')) {
    return 'refresh'
  }

  if (path.includes('login')) {
    return 'password-login'
  }

  return 'unknown'
}

/**
 * Enforces the plugin's access rules on **every** login, including the ones the
 * plugin does not own.
 *
 * `access.isAllowed` / `allowedRoles` / `allowedDomains` gate the magic link,
 * passkey and OAuth flows in the endpoints themselves. Payload keeps its own
 * email+password login and password-reset flow available on the same
 * collection, and neither of those knows about the rules — so without this hook
 * an excluded account (say a `viewer`) could request a password reset, set a
 * password and hold a full admin session.
 *
 * Payload runs the `beforeLogin` hooks in `loginOperation`, `resetPassword`
 * (which issues a session after writing the new password) and in this plugin's
 * `issuePayloadSession`, so one hook covers all of them. `resetPassword` runs in
 * a transaction, which means a rejection rolls the new password back.
 *
 * The user document is re-read with `depth: 1` before the rules run: Payload's
 * own login operations hand the hook a document with *raw* relationship ids,
 * which no role rule could match (the pre-fix behaviour locked every admin out
 * as soon as `allowedRoles` was configured).
 *
 * The rejection uses Payload's own `AuthenticationError`, so a caller cannot
 * tell "unknown account" from "account exists but is not allowed".
 */
export function createBeforeLoginAccessGuard(
  options: ResolvedAuthPluginOptions,
): CollectionBeforeLoginHook {
  return async ({ context, req, user }) => {
    if (!user) {
      return user
    }

    const record = user as unknown as Record<string, unknown>
    const email = typeof record.email === 'string' ? record.email : ''
    const method = detectAccessMethod(req, context as Record<string, unknown> | undefined)

    const hydrated =
      record.id !== undefined && typeof req.payload?.findByID === 'function' ?
        await loadUserForAccessCheck({
          payload: req.payload,
          req,
          userId: record.id as number | string,
          usersSlug: options.usersSlug,
        })
      : null

    const decision = await evaluateAccess({
      email,
      method,
      options,
      payload: req.payload,
      req,
      user: hydrated ?? record,
    })

    if (!decision.allowed) {
      req.payload.logger.warn(
        { method, reason: decision.reason, userId: record.id },
        'Login denied by access rules',
      )

      throw new AuthenticationError(req.t)
    }

    return user
  }
}
