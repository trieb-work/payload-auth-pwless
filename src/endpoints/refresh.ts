import type { Endpoint, PayloadRequest } from 'payload'

import { refreshOperation } from 'payload'
import { generatePayloadCookie } from 'payload/shared'

import type { ResolvedAuthPluginOptions } from '../types.js'

import { isSessionUserForCollection } from '../utilities/access.js'
import { asCollectionSlug } from '../utilities/collectionSlug.js'
import { authJson } from '../utilities/cookies.js'
import { getClientIdentifier, getClientIp } from '../utilities/getClientIp.js'
import { consumeRateLimit, rateLimitHeaders } from '../utilities/rateLimiter.js'

/**
 * Token refresh endpoint:
 * - POST /api/auth/refresh
 *
 * This is a thin, parity-preserving wrapper around Payload's own
 * `refreshOperation`, so a token refreshed through this plugin is byte-for-byte
 * what `/api/users/refresh-token` would have produced (same secret, same
 * `tokenExpiration`, same `sid`, same `payload-token` cookie attributes) — and
 * subject to the same access rules, which are enforced inside the operation by a
 * `beforeOperation` hook rather than here. The only extras are the plugin's
 * rate limit and the cookie handling.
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

        // The access rules are re-checked by the users collection's
        // `beforeOperation` hook, which `refreshOperation` runs below — the same
        // hook guards Payload's own `/api/<users>/refresh-token`, so both doors
        // enforce them identically. A denial revokes the sessions and surfaces
        // here as a rejected operation.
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
