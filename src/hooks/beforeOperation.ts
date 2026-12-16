import type { CollectionBeforeOperationHook, CollectionSlug, PayloadRequest } from 'payload'

import { APIError, AuthenticationError, Forbidden } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types.js'

import { isSessionUserForCollection } from '../utilities/access.js'
import { getClientIdentifier } from '../utilities/getClientIp.js'
import { isLoginAllowedForUser, loadUserForAccessCheck } from '../utilities/loginGuard.js'
import { revokeAllPayloadSessions } from '../utilities/nativeSession.js'
import { consumeRateLimit } from '../utilities/rateLimiter.js'

/**
 * `beforeOperation` guard on the users collection. It covers the Payload
 * operations that bypass the plugin's own endpoints:
 *
 * - **`refresh`** — Payload's native `POST /api/<users>/refresh-token` (what the
 *   admin panel's `autoRefresh` calls) and the GraphQL `refreshToken` mutation.
 *   Without this hook they extend a session without ever consulting
 *   `access.isAllowed` / `allowedRoles` / `allowedDomains`, so a user who lost
 *   access would stay logged in for as long as the browser keeps refreshing.
 *   The rules are evaluated on every refresh; a denial revokes all of the
 *   user's sessions and fails the request with `401`.
 * - **`login`, `resetPassword`, `forgotPassword` and the first-user
 *   registration** — rejected with `403` unless `passwordLogin.enabled` is on.
 *   The plugin keeps Payload's local strategy registered (native sessions need
 *   it), so this is what keeps the password endpoints shut.
 * - **`forgotPassword`** while password login *is* enabled — rate limited per
 *   address and per IP, so Payload's reset mail cannot be used to flood an
 *   inbox past the magic link send budget.
 */
export function createBeforeOperationGuard(
  options: ResolvedAuthPluginOptions,
): CollectionBeforeOperationHook {
  const clientIpOptions = {
    forwardedForIndex: options.rateLimit.forwardedForIndex,
    headers: options.rateLimit.clientIpHeaders,
  }

  return async ({ args, operation, req }) => {
    switch (operation) {
      case 'create':
        if (
          !options.passwordLogin.enabled &&
          (isFirstRegisterRequest(req, options) || (await isGraphQLFirstUserCreate(req, options)))
        ) {
          throw new Forbidden(req.t)
        }
        return

      case 'forgotPassword':
        if (!options.passwordLogin.enabled) {
          throw new Forbidden(req.t)
        }

        await enforcePasswordResetLimits({
          args: args as { data?: { email?: unknown; username?: unknown } },
          clientIpOptions,
          options,
          req,
        })
        return

      case 'login':
      case 'resetPassword':
        if (!options.passwordLogin.enabled) {
          throw new Forbidden(req.t)
        }
        return

      case 'refresh':
        await enforceAccessOnRefresh({ options, req })
        return

      default:
        return
    }
  }
}

/**
 * Payload's public first-user registration creates the account with a password
 * and logs it in. It is a password flow, so it follows `passwordLogin`.
 */
function isFirstRegisterRequest(req: PayloadRequest, options: ResolvedAuthPluginOptions): boolean {
  try {
    const pathname = new URL(req.url ?? '', 'http://localhost').pathname

    return stripTrailingSlash(pathname).endsWith(`/${options.usersSlug}/first-register`)
  } catch {
    return false
  }
}

/** Drops trailing slashes, which Next adds with `trailingSlash: true`. */
function stripTrailingSlash(pathname: string): string {
  return pathname.replace(/\/+$/, '')
}

/**
 * Payload's GraphQL `registerFirstUser<Users>` mutation does not go through the
 * REST `first-register` route: it posts to the GraphQL endpoint and runs the
 * same operation (an anonymous `create` of the first user). On a database
 * without transactions the account would survive the rejected follow-up login,
 * so refuse the create itself.
 *
 * Only an anonymous create inside a GraphQL request against an empty users
 * collection is matched. That includes any other anonymous create in a GraphQL
 * request (e.g. a custom mutation) while password login is off. The plugin's
 * own flows (magic link, OAuth) never run through GraphQL, and a signed-in user
 * creating accounts is unaffected.
 *
 * A GraphQL request is recognised by `req.payloadAPI === 'GraphQL'` (set by
 * Payload's GraphQL handler), falling back to the request path ending in the
 * GraphQL route so a Next `basePath` or `trailingSlash` cannot bypass it.
 */
async function isGraphQLFirstUserCreate(
  req: PayloadRequest,
  options: ResolvedAuthPluginOptions,
): Promise<boolean> {
  if (req.user) {
    return false
  }

  if (req.payloadAPI !== 'GraphQL' && !isGraphQLPath(req)) {
    return false
  }

  const { totalDocs } = await req.payload.count({
    collection: options.usersSlug as CollectionSlug,
    overrideAccess: true,
    req,
  })

  return totalDocs === 0
}

function isGraphQLPath(req: PayloadRequest): boolean {
  try {
    const routes = req.payload.config?.routes
    const graphQLPath = `${routes?.api ?? '/api'}${routes?.graphQL ?? '/graphql'}`
    const pathname = stripTrailingSlash(new URL(req.url ?? '', 'http://localhost').pathname)

    return pathname.endsWith(graphQLPath)
  } catch {
    return false
  }
}

async function enforcePasswordResetLimits(args: {
  args: { data?: { email?: unknown; username?: unknown } }
  clientIpOptions: { forwardedForIndex: 'first' | 'last'; headers: string[] }
  options: ResolvedAuthPluginOptions
  req: PayloadRequest
}): Promise<void> {
  const { args: operationArgs, clientIpOptions, options, req } = args
  const { payload } = req

  const ipLimit = await consumeRateLimit({
    collection: options.rateLimitSlug,
    enabled: options.rateLimit.enabled,
    identifier: `password-reset:ip:${getClientIdentifier(req, clientIpOptions)}`,
    max: options.rateLimit.passwordResetPerIp.max,
    payload,
    req,
    windowSeconds: options.rateLimit.passwordResetPerIp.windowSeconds,
  })

  // Every request counts against the address — whether or not an account
  // exists — so the limit reveals nothing about which addresses are registered.
  const { email, username } = operationArgs.data ?? {}
  const subject =
    [email, username]
      .find((value): value is string => typeof value === 'string' && value.trim().length > 0)
      ?.toLowerCase()
      .trim() ?? ''

  const addressLimit = await consumeRateLimit({
    collection: options.rateLimitSlug,
    enabled: options.rateLimit.enabled,
    identifier: `password-reset:address:${subject}`,
    max: options.rateLimit.passwordResetPerEmail.max,
    payload,
    req,
    windowSeconds: options.rateLimit.passwordResetPerEmail.windowSeconds,
  })

  if (!ipLimit.allowed || !addressLimit.allowed) {
    payload.logger.warn('Password reset request rate limited')

    throw new APIError('Too many requests. Please try again later.', 429)
  }
}

async function enforceAccessOnRefresh(args: {
  options: ResolvedAuthPluginOptions
  req: PayloadRequest
}): Promise<void> {
  const { options, req } = args
  const { payload } = req

  // Payload itself answers "no user" with `403`; there is nothing to evaluate.
  if (!isSessionUserForCollection(req.user, options.usersSlug)) {
    return
  }

  const sessionUserId = (req.user as { id: number | string }).id

  const freshUser = await loadUserForAccessCheck({
    payload,
    req,
    userId: sessionUserId,
    usersSlug: options.usersSlug,
  })

  if (!freshUser) {
    payload.logger.error(
      { userId: sessionUserId },
      'Token refresh denied: the user document could not be loaded',
    )
    throw new AuthenticationError(req.t)
  }

  const emailValue = freshUser.email ?? (req.user as { email?: unknown } | null)?.email
  const decision = await isLoginAllowedForUser({
    email: typeof emailValue === 'string' ? emailValue : '',
    method: 'refresh',
    options,
    payload,
    req,
    user: freshUser as unknown as Record<string, unknown>,
  })

  if (decision.allowed) {
    return
  }

  payload.logger.warn(
    { reason: decision.reason, userId: sessionUserId },
    'Token refresh denied by access rules — revoking the sessions',
  )

  try {
    // Deliberately outside the operation's transaction (no `req`): the
    // rejection below aborts it, and a rolled-back revocation would leave the
    // sessions alive.
    await revokeAllPayloadSessions({
      payload,
      userId: sessionUserId,
      usersSlug: options.usersSlug,
    })
  } catch (error) {
    payload.logger.error({ err: error, userId: sessionUserId }, 'Session revocation failed')
  }

  throw new AuthenticationError(req.t)
}
