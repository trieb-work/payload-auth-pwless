import type { Endpoint, PayloadRequest } from 'payload'

import { timingSafeEqual } from 'crypto'

import type { ResolvedAuthPluginOptions } from '../types.js'

import { asLoosePayload } from '../utilities/loosePayload.js'
import { issuePayloadSession } from '../utilities/nativeSession.js'
import { generateUnusablePassword } from '../utilities/passwords.js'
import { isSafeRedirectPath } from '../utilities/requestOrigin.js'

/**
 * Constant-time comparison of two secrets. Length differences are folded into
 * the result instead of returning early, so the comparison does not leak the
 * secret's length or prefix.
 */
function secretsMatch(provided: null | string, expected: string): boolean {
  if (!provided) {
    return false
  }

  const providedBytes = Buffer.from(provided)
  const expectedBytes = Buffer.from(expected)

  if (providedBytes.length !== expectedBytes.length) {
    // Still compare against the expected value to keep the timing similar.
    timingSafeEqual(expectedBytes, expectedBytes)
    return false
  }

  return timingSafeEqual(providedBytes, expectedBytes)
}

/**
 * Creates a GET endpoint for agent/browser auto-login on localhost.
 *
 * Security model:
 * - The endpoint is only registered when `enableAgentLogin: true` is passed
 *   to the plugin config. It is a development/CI convenience only: enabling it
 *   in production turns a shared secret and the `Host` header into a login
 *   bypass.
 * - It only responds to requests from allowlisted (localhost) hostnames.
 * - Requires a shared secret (`agentLogin.secret` option or the
 *   `AGENT_AUTO_LOGIN_SECRET` env var) as matching query param, compared in
 *   constant time.
 * - Creates or reuses a single agent user (default `agent@localhost.dev`).
 *
 * Usage:
 *   GET /api/auth/agent-login?secret=<secret>&returnUrl=/
 */
export function createAgentLoginEndpoint(options: ResolvedAuthPluginOptions): Endpoint {
  const isAllowedHost = (host: string): boolean => {
    const hostname = host.split(':')[0]
    return options.agentLogin.allowedHostnames.includes(hostname)
  }

  return {
    handler: async (req: PayloadRequest) => {
      const { payload } = req

      const host = req.headers?.get?.('host') || ''
      if (!isAllowedHost(host)) {
        payload.logger.warn({ host }, 'Agent login denied — non-allowlisted host')
        return new Response('Forbidden', { status: 403 })
      }

      const secret = options.agentLogin.secret || process.env.AGENT_AUTO_LOGIN_SECRET
      if (!secret) {
        payload.logger.warn('Agent login denied — no agent login secret configured')
        return new Response('Forbidden', { status: 403 })
      }

      const url = new URL(req.url || '/', options.serverURL)
      const providedSecret = url.searchParams.get('secret')
      if (!secretsMatch(providedSecret, secret)) {
        payload.logger.warn('Agent login denied — invalid secret provided')
        return new Response('Forbidden', { status: 403 })
      }

      const agentEmail = options.agentLogin.email
      let user
      try {
        const result = await asLoosePayload(payload).find({
          collection: options.usersSlug,
          depth: 0,
          limit: 1,
          where: { email: { equals: agentEmail } },
        })
        user = result.docs[0]
      } catch (err) {
        payload.logger.error({ err }, 'Agent login: failed to find user')
        return new Response('Internal error', { status: 500 })
      }

      if (!user) {
        try {
          const data: Record<string, unknown> = {
            // `userData` first so a misconfiguration cannot replace the
            // identity or the (random, never disclosed) password.
            ...(options.agentLogin.userData ?? {}),
            email: agentEmail,
            password: generateUnusablePassword(),
          }
          if (options.enableOnboarding) {
            data.firstName = 'Agent'
            data.lastName = 'Browser'
            data.onboardingComplete = true
          }
          if (options.defaultContext) {
            data.applicationContext = options.defaultContext
          }
          user = await asLoosePayload(payload).create({
            collection: options.usersSlug,
            data,
          })
          payload.logger.info({ userId: user.id }, 'Agent login: created agent user')
        } catch (err) {
          payload.logger.error({ err }, 'Agent login: failed to create user')
          return new Response('Internal error', { status: 500 })
        }
      }

      const session = await issuePayloadSession({
        loginMethod: 'agent-login',
        payload,
        req,
        respectLockout: options.accountLockout.blockPasswordlessLogins,
        userId: String(user.id),
        usersSlug: options.usersSlug,
      })

      const headers = new Headers({ 'Cache-Control': 'no-store' })
      headers.append('Set-Cookie', session.cookie)

      const requestedReturnUrl = url.searchParams.get('returnUrl') || options.adminRoute
      headers.append(
        'Location',
        isSafeRedirectPath(requestedReturnUrl) ? requestedReturnUrl : options.adminRoute,
      )

      payload.logger.info({ userId: user.id }, 'Agent login: session created')

      return new Response(null, { headers, status: 302 })
    },
    method: 'get',
    path: '/auth/agent-login',
  }
}
