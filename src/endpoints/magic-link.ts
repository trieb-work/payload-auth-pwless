import type { Endpoint, PayloadRequest } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types'

import {
  buildMagicLinkEmail,
  resolveEmailConfig,
  resolveEmailFrom,
  resolveEmailSubject,
} from '../utilities/emailTemplates'
import { AuthErrors } from '../utilities/errorResponses'
import { getClientIp } from '../utilities/getClientIp'
import { asLoosePayload } from '../utilities/loosePayload'
import { issuePayloadSession } from '../utilities/nativeSession'
import { generateUnusablePassword } from '../utilities/passwords'
import { magicLinkRateLimit } from '../utilities/rateLimit'
import { getLoginPath, getRequestOrigin } from '../utilities/requestOrigin'
import { hashToken, signMagicLinkToken, verifyMagicLinkToken } from '../utilities/tokens'
import { validateMagicLinkRequest } from '../utilities/validation'

/**
 * Creates the magic link endpoints:
 * - POST /api/auth/magic-link/request  — sends a magic link email
 * - POST /api/auth/magic-link/verify   — verifies a magic link token and logs in
 */
export function createMagicLinkEndpoints(options: ResolvedAuthPluginOptions): Endpoint[] {
  const contextNames = Object.keys(options.contexts)

  return [
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req

        // Apply rate limiting
        const rateLimitResult = await magicLinkRateLimit(req)
        if (!rateLimitResult.success) {
          return Response.json(
            { error: 'Too many requests' },
            {
              headers: {
                'Retry-After': '900',
                'X-RateLimit-Limit': '5',
                'X-RateLimit-Remaining': '0',
                'X-RateLimit-Reset': String(Math.ceil((rateLimitResult.resetTime || 0) / 1000)),
              },
              status: 429,
            },
          )
        }

        let body: unknown
        try {
          body = await req.json!()
        } catch {
          return AuthErrors.invalidRequest('Invalid JSON in request body')
        }

        // Validate input
        const validation = validateMagicLinkRequest(body, contextNames)
        if (validation.error) {
          return AuthErrors.invalidRequest(validation.error)
        }

        const { applicationContext, email } = validation.data!

        try {
          // Find user by email
          const result = await asLoosePayload(payload).find({
            collection: options.usersSlug,
            depth: 1,
            limit: 1,
            where: { email: { equals: email } },
          })

          let user = result.docs[0]

          // Custom guard — e.g. restrict an admin context to certain roles
          // or email domains. Defaults to allowing every request.
          if (options.magicLink.allowUser) {
            const allowed = await options.magicLink.allowUser({
              context: applicationContext,
              email,
              payload,
              req,
              user: (user as null | Record<string, unknown>) ?? null,
            })
            if (!allowed) {
              payload.logger.warn(
                { context: applicationContext, email },
                'Magic link request denied by allowUser guard',
              )
              return Response.json({ error: 'Access denied' }, { status: 403 })
            }
          }

          if (!user) {
            if (!options.magicLink.autoCreateUsers) {
              payload.logger.warn(
                { email },
                'Magic link request for unknown user (autoCreateUsers disabled)',
              )
              // Return success to prevent email enumeration
              return Response.json({ success: true })
            }

            // Auto-create user (passwordless registration)
            payload.logger.info({ email }, 'Creating new user via magic link request')
            const data: Record<string, unknown> = {
              email,
              // Payload requires a password while its local strategy is enabled;
              // this one is random and never disclosed.
              password: generateUnusablePassword(),
            }
            const context = applicationContext || options.defaultContext
            if (contextNames.length > 0 && context) {
              data.applicationContext = context
            }
            user = await asLoosePayload(payload).create({
              collection: options.usersSlug,
              data,
            })
          }

          // Generate magic link token
          const token = await signMagicLinkToken(
            {
              applicationContext,
              email: user.email as string,
            },
            options.tokens.magicLinkValidity,
          )

          // The link is single use. The old flag lived on the session document,
          // which no longer exists, so the hashed token is stored here and
          // consumed atomically on verification.
          await asLoosePayload(payload).create({
            collection: options.magicLinkTokensSlug,
            data: {
              ...(applicationContext ? { applicationContext } : {}),
              email: user.email as string,
              expiresAt: new Date(
                Date.now() + options.tokens.magicLinkValidity * 1000,
              ).toISOString(),
              tokenHash: hashToken(token),
              user: String(user.id),
            },
            req,
          })

          // Build magic link URL from the actual request origin
          const origin = getRequestOrigin(req, options.serverURL)
          const loginPath = getLoginPath(options, applicationContext, req.headers?.get?.('host'))
          const magicLinkUrl = `${origin}${loginPath}?token=${token}`

          // Resolve email configuration (per-context overrides > global > defaults)
          const context = applicationContext || (user.applicationContext as string | undefined)
          const emailConfig = resolveEmailConfig(options, context)
          const emailSubject = resolveEmailSubject(emailConfig, context)
          const emailFrom = resolveEmailFrom(emailConfig)
          const emailHtml = await buildMagicLinkEmail(emailConfig, {
            context,
            email: user.email as string,
            url: magicLinkUrl,
          })

          // Fire-and-forget: send email without awaiting to prevent
          // Payload's handleEndpoints from intercepting APIError responses.
          // Errors are logged but never exposed to the client (anti-enumeration).
          void payload
            .sendEmail({
              from: emailFrom,
              html: emailHtml,
              subject: emailSubject,
              to: user.email,
            })
            .then(() => {
              payload.logger.info({ email, userId: user.id }, 'Magic link sent')
            })
            .catch((emailError: unknown) => {
              payload.logger.error({ email, err: emailError }, 'Failed to send magic link email')
            })

          return Response.json({ success: true })
        } catch (error) {
          payload.logger.error({ err: error }, 'Magic link request failed')
          // Always return 200 to prevent email enumeration
          return Response.json({ success: true })
        }
      },
      method: 'post',
      path: '/auth/magic-link/request',
    },
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req

        let body: { token?: string }
        try {
          body = await req.json!()
        } catch {
          return Response.json({ error: 'Invalid request body' }, { status: 400 })
        }

        const { token } = body

        if (!token) {
          return Response.json({ error: 'Token is required' }, { status: 400 })
        }

        try {
          // Verify magic link token
          const claims = await verifyMagicLinkToken(token)

          // Atomic, single-use consumption: the conditional update only matches
          // a hashed token that is unconsumed and unexpired, so a replay or two
          // parallel clicks cannot both start a session.
          const consumed = await payload.db.updateOne({
            collection: options.magicLinkTokensSlug as never,
            data: { consumedAt: new Date().toISOString() },
            req,
            where: {
              and: [
                { tokenHash: { equals: hashToken(token) } },
                { consumedAt: { exists: false } },
                { expiresAt: { greater_than: new Date().toISOString() } },
              ],
            } as never,
          })

          if (!consumed) {
            payload.logger.warn(
              { jti: claims.jti },
              'Magic link replay attempt rejected - token already used',
            )
            return Response.json({ error: 'Invalid or expired magic link' }, { status: 401 })
          }

          // Find user by email
          const result = await asLoosePayload(payload).find({
            collection: options.usersSlug,
            depth: 1,
            limit: 1,
            where: { email: { equals: claims.email } },
          })

          const user = result.docs[0]
          if (!user) {
            payload.logger.warn(
              { email: claims.email },
              'Magic link verification failed - user not found',
            )
            return Response.json({ error: 'User not found' }, { status: 404 })
          }

          // Native Payload session. The beforeLogin access guard runs inside.
          const session = await issuePayloadSession({
            loginMethod: 'magic-link-verify',
            payload,
            req,
            respectLockout: options.accountLockout.blockPasswordlessLogins,
            userId: String(user.id),
            usersSlug: options.usersSlug,
          })

          const needsOnboarding =
            options.enableOnboarding &&
            (!user.firstName || !user.lastName || !user.onboardingComplete)

          payload.logger.info(
            {
              clientIp: getClientIp(req),
              email: user.email,
              needsOnboarding,
              userId: user.id,
            },
            'Magic link verification successful',
          )

          const headers = new Headers({ 'Content-Type': 'application/json' })
          headers.append('Set-Cookie', session.cookie)

          return new Response(
            JSON.stringify({
              needsOnboarding,
              user: { id: String(user.id), email: user.email },
            }),
            { headers, status: 200 },
          )
        } catch (error) {
          payload.logger.error({ err: error }, 'Magic link verification failed')
          return Response.json({ error: 'Invalid or expired magic link' }, { status: 401 })
        }
      },
      method: 'post',
      path: '/auth/magic-link/verify',
    },
  ]
}
