import type { Endpoint, Payload, PayloadRequest } from 'payload'

import { logoutOperation } from 'payload'
import { generateExpiredPayloadCookie } from 'payload/shared'

import type { ResolvedAuthPluginOptions } from '../types.js'

import { isSessionUserForCollection } from '../utilities/access.js'
import { asCollectionSlug } from '../utilities/collectionSlug.js'
import { authJson } from '../utilities/cookies.js'
import { getClientIdentifier, getClientIp } from '../utilities/getClientIp.js'
import { revokeAllPayloadSessions } from '../utilities/nativeSession.js'
import { consumeRateLimit, rateLimitHeaders } from '../utilities/rateLimiter.js'

/** Legacy cookie name from v0.2.0, cleared so upgrades lose it cleanly. */
const LEGACY_REFRESH_COOKIE = 'refresh-token'

/**
 * Creates the logout endpoints:
 * - POST /api/auth/logout     — ends the current session
 * - POST /api/auth/logout-all — ends every session of the user
 *
 * Both work on Payload's native session model: the `sid` is removed from the
 * user's `sessions` array, which invalidates the JWT everywhere it is presented,
 * and the `payload-token` cookie is expired with Payload's own helper so the
 * attributes match the cookie that was set.
 */
export function createLogoutEndpoints(options: ResolvedAuthPluginOptions): Endpoint[] {
  const clientIpOptions = {
    forwardedForIndex: options.rateLimit.forwardedForIndex,
    headers: options.rateLimit.clientIpHeaders,
  }

  function expiredPayloadCookie(payload: Payload): string {
    const collection = payload.collections[asCollectionSlug(options.usersSlug)]

    return generateExpiredPayloadCookie({
      collectionAuthConfig:
        collection?.config.auth ?? ({ cookies: { secure: options.cookieSecure } } as never),
      cookiePrefix: payload.config.cookiePrefix,
      returnCookieAsObject: false,
    }) as unknown as string
  }

  function expiredLegacyCookie(): string {
    const secure = options.cookieSecure ? 'Secure; ' : ''
    return `${LEGACY_REFRESH_COOKIE}=; HttpOnly; ${secure}SameSite=Lax; Path=/; Max-Age=0`
  }

  return [
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req

        const limit = await consumeRateLimit({
          collection: options.rateLimitSlug,
          enabled: options.rateLimit.enabled,
          identifier: `logout:${getClientIdentifier(req, clientIpOptions)}`,
          max: 30,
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

        try {
          const collection = payload.collections[asCollectionSlug(options.usersSlug)]

          if (collection?.config.auth && req.user) {
            await logoutOperation({ collection, req } as never)
          }

          payload.logger.info(
            { clientIp: getClientIp(req, clientIpOptions), userId: req.user?.id },
            'User logged out',
          )

          return authJson(
            { success: true },
            { cookies: [expiredPayloadCookie(payload), expiredLegacyCookie()] },
          )
        } catch (error) {
          payload.logger.error({ err: error }, 'Logout failed')
          return authJson({ error: 'Logout failed' }, { status: 500 })
        }
      },
      method: 'post',
      path: '/auth/logout',
    },
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req

        if (!isSessionUserForCollection(req.user, options.usersSlug)) {
          return authJson({ error: 'Authentication required' }, { status: 401 })
        }

        const user = req.user as unknown as Record<string, unknown>

        try {
          await revokeAllPayloadSessions({
            payload,
            req,
            userId: String(user.id),
            usersSlug: options.usersSlug,
          })

          payload.logger.info(
            { clientIp: getClientIp(req, clientIpOptions), userId: user.id },
            'All sessions ended',
          )

          return authJson(
            { success: true },
            { cookies: [expiredPayloadCookie(payload), expiredLegacyCookie()] },
          )
        } catch (error) {
          payload.logger.error({ err: error }, 'Logout all sessions failed')
          return authJson({ error: 'Logout failed' }, { status: 500 })
        }
      },
      method: 'post',
      path: '/auth/logout-all',
    },
  ]
}
