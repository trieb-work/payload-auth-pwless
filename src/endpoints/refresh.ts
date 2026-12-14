import type { Endpoint, PayloadRequest } from 'payload'

import { refreshOperation } from 'payload'
import { generatePayloadCookie } from 'payload/shared'

import type { ResolvedAuthPluginOptions } from '../types'

import { isSessionUserForCollection } from '../utilities/access'
import { asCollectionSlug } from '../utilities/collectionSlug'
import { authJson } from '../utilities/cookies'
import { getClientIdentifier, getClientIp } from '../utilities/getClientIp'
import { isLoginAllowedForUser, loadUserForAccessCheck } from '../utilities/loginGuard'
import { revokeAllPayloadSessions } from '../utilities/nativeSession'
import { consumeRateLimit, rateLimitHeaders } from '../utilities/rateLimiter'

/**
 * Token refresh endpoint:
 * - POST /api/auth/refresh
 *
 * This is a thin, parity-preserving wrapper around Payload's own
 * `refreshOperation`, so a token refreshed through this plugin is byte-for-byte
 * what `/api/users/refresh-token` would have produced (same secret, same
 * `tokenExpiration`, same `sid`, same `payload-token` cookie attributes).
 *
 * v0.2.0 signed its own access token with the raw `PAYLOAD_SECRET`, which
 * Payload cannot verify — the browser then kept a token the server rejected
 * ~15 minutes later. There is exactly one token format now: Payload's.
 */
export function createRefreshEndpoints(options: ResolvedAuthPluginOptions): Endpoint[] {
  const clientIpOptions = {
    forwardedForIndex: options.rateLimit.forwardedForIndex,
    headers: options.rateLimit.clientIpHeaders,
  }

  return [
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req

        const limit = await consumeRateLimit({
          collection: options.rateLimitSlug,
          enabled: options.rateLimit.enabled,
          identifier: `refresh:${getClientIdentifier(req, clientIpOptions)}`,
          max: 120,
          payload,
          req,
          windowSeconds: 60,
        })

        if (!limit.allowed) {
          return authJson(
            { error: 'Too many requests. Please try again later.' },
            { headers: rateLimitHeaders(limit), status: 429 },
          )
        }

        // Refresh keeps the session alive that the caller already has. Without
        // a (still valid) token there is nothing to refresh — Payload's own
        // endpoint behaves the same way.
        if (!isSessionUserForCollection(req.user, options.usersSlug)) {
          return authJson({ error: 'Authentication required' }, { status: 401 })
        }

        const sessionUserId = (req.user as { id: number | string }).id

        // Re-check the access rules on *every* refresh. A user who lost the
        // role that granted access must not be able to keep extending the
        // session until the `sessions` array is cleared by hand; Payload's own
        // refresh path does not know about these rules either, which is what
        // the users `afterChange` hook covers.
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
          return authJson({ error: 'Token could not be refreshed' }, { status: 401 })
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

        if (!decision.allowed) {
          payload.logger.warn(
            { reason: decision.reason, userId: sessionUserId },
            'Token refresh denied by access rules — revoking the sessions',
          )

          try {
            await revokeAllPayloadSessions({
              payload,
              req,
              userId: sessionUserId,
              usersSlug: options.usersSlug,
            })
          } catch (error) {
            payload.logger.error({ err: error, userId: sessionUserId }, 'Session revocation failed')
          }

          return authJson({ error: 'Token could not be refreshed' }, { status: 401 })
        }

        try {
          const collection = payload.collections[asCollectionSlug(options.usersSlug)]

          if (!collection?.config.auth) {
            return authJson({ error: 'Authentication is not configured' }, { status: 500 })
          }

          const result = (await refreshOperation({ collection, req } as never)) as {
            exp?: number
            refreshedToken?: string
            user?: unknown
          }

          if (!result.refreshedToken) {
            return authJson({ error: 'Token could not be refreshed' }, { status: 401 })
          }

          const cookie = generatePayloadCookie({
            collectionAuthConfig: collection.config.auth,
            cookiePrefix: payload.config.cookiePrefix,
            token: result.refreshedToken,
          })

          payload.logger.info(
            { clientIp: getClientIp(req, clientIpOptions), userId: req.user?.id },
            'Token refresh successful',
          )

          return authJson(
            { exp: result.exp, user: { id: req.user.id, email: req.user.email } },
            { cookies: [cookie] },
          )
        } catch (error) {
          payload.logger.warn({ err: error }, 'Token refresh rejected')
          return authJson({ error: 'Token could not be refreshed' }, { status: 401 })
        }
      },
      method: 'post',
      path: '/auth/refresh',
    },
  ]
}
