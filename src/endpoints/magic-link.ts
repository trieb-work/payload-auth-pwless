import type { Endpoint, PayloadRequest } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types'

import { authJson } from '../utilities/cookies'
import {
  buildMagicLinkEmail,
  resolveEmailConfig,
  resolveEmailFrom,
} from '../utilities/emailTemplates'
import { getClientIdentifier, getClientIp } from '../utilities/getClientIp'
import {
  isLoginAllowedForUser,
  resolveMagicLinkUser,
  resolveRequestLanguage,
} from '../utilities/loginGuard'
import { asLoosePayload } from '../utilities/loosePayload'
import { magicLinkTokenLifetime, refreshNewestPendingMagicLink } from '../utilities/magicLinkTokens'
import { issuePayloadSession } from '../utilities/nativeSession'
import { consumeRateLimit, hashRateLimitKey, rateLimitHeaders } from '../utilities/rateLimiter'
import { buildMagicLinkUrl } from '../utilities/requestOrigin'
import { applyResponseFloor } from '../utilities/responseTiming'
import { hashToken, signMagicLinkToken, verifyMagicLinkToken } from '../utilities/tokens'
import { sanitizeString, validateEmail, validateToken } from '../utilities/validation'

/**
 * The single response every magic link request receives, regardless of whether
 * the address exists, whether it is allowed and whether the mail was sent.
 *
 * Account enumeration is the reason this is a constant: an attacker must not be
 * able to turn the login form into a "is this person a customer?" oracle.
 */
const GENERIC_MAGIC_LINK_RESPONSE = {
  message: 'If the address belongs to an active account, a login link is on its way.',
  success: true,
}

const GENERIC_MAGIC_LINK_ERROR = {
  error: 'This link is invalid, expired or has already been used.',
}

/**
 * Truncated hash used in log lines so audit output never contains a raw email
 * address. Correlatable within one log stream, not reversible.
 */
function emailReference(email: string): string {
  return hashRateLimitKey(email).slice(0, 12)
}

function normalizeEmail(value: unknown): string {
  return typeof value === 'string' ? value.toLowerCase().trim() : ''
}

/**
 * Creates the magic link endpoints:
 * - POST /api/auth/magic-link/request — emails a single-use login link
 * - POST /api/auth/magic-link/verify  — consumes the link and starts a session
 */
export function createMagicLinkEndpoints(options: ResolvedAuthPluginOptions): Endpoint[] {
  const contextNames = Object.keys(options.contexts)
  const clientIpOptions = {
    forwardedForIndex: options.rateLimit.forwardedForIndex,
    headers: options.rateLimit.clientIpHeaders,
  }

  return [
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req
        const startedAt = Date.now()

        // Every generic outcome goes through the same floor: the email
        // round-trip makes the allowed path measurably slower, and answering
        // both paths no earlier than the floor hides that difference for
        // providers that answer faster than the floor (see
        // `magicLink.minResponseMs`, default 1200 ms).
        const finish = async (): Promise<Response> => {
          await applyResponseFloor(startedAt, options.magicLink.minResponseMs)
          return authJson(GENERIC_MAGIC_LINK_RESPONSE)
        }

        const ipLimit = await consumeRateLimit({
          collection: options.rateLimitSlug,
          enabled: options.rateLimit.enabled,
          identifier: `magic-link:request:${getClientIdentifier(req, clientIpOptions)}`,
          max: options.rateLimit.magicLinkRequestPerIp.max,
          payload,
          req,
          windowSeconds: options.rateLimit.magicLinkRequestPerIp.windowSeconds,
        })

        if (!ipLimit.allowed) {
          payload.logger.warn(
            { clientIp: getClientIp(req, clientIpOptions) },
            'Magic link request rate limited',
          )
          return authJson(
            { error: 'Too many requests. Please try again later.' },
            { headers: rateLimitHeaders(ipLimit), status: 429 },
          )
        }

        let body: unknown
        try {
          body = await req.json!()
        } catch {
          return authJson({ error: 'Invalid JSON in request body' }, { status: 400 })
        }

        const rawEmail = (body as { email?: unknown } | null)?.email
        const rawContext = (body as { applicationContext?: unknown } | null)?.applicationContext

        const emailError = validateEmail(rawEmail)
        if (emailError) {
          return authJson({ error: emailError }, { status: 400 })
        }

        const email = sanitizeString(rawEmail).toLowerCase()

        let applicationContext: string | undefined
        if (rawContext) {
          if (typeof rawContext !== 'string' || !contextNames.includes(rawContext)) {
            return authJson(
              { error: `Invalid application context. Must be one of: ${contextNames.join(', ')}` },
              { status: 400 },
            )
          }
          applicationContext = sanitizeString(rawContext)
        }

        try {
          const lookup = await resolveMagicLinkUser({
            context: applicationContext,
            email,
            options,
            payload,
            req,
          })

          if (!lookup.user || lookup.reason === 'unknown-user') {
            payload.logger.warn(
              { emailRef: emailReference(email), reason: lookup.reason },
              'Magic link request not sent',
            )
            return await finish()
          }

          if (lookup.reason !== 'allowed' && lookup.reason !== 'created') {
            payload.logger.warn(
              { emailRef: emailReference(email), reason: lookup.reason, userId: lookup.user.id },
              'Magic link request denied by access rules',
            )
            return await finish()
          }

          const user = lookup.user
          const userId = String(user.id)

          // Per-address send budget. Counted *only* here — after the access
          // rules decided that a link would go out — so an attacker cannot
          // exhaust the bucket of an unknown or disallowed address. Hitting the
          // limit never answers 429 (that would be an existence oracle): the
          // reply stays generic, no mail is sent, and the link that was
          // delivered last is kept usable.
          const emailLimit = await consumeRateLimit({
            collection: options.rateLimitSlug,
            enabled: options.rateLimit.enabled,
            identifier: `magic-link:send:email:${email}`,
            max: options.rateLimit.magicLinkRequestPerEmail.max,
            payload,
            req,
            windowSeconds: options.rateLimit.magicLinkRequestPerEmail.windowSeconds,
          })

          if (!emailLimit.allowed) {
            payload.logger.warn(
              { emailRef: emailReference(email), userId },
              'Magic link send budget exhausted — keeping the previous link valid',
            )

            await refreshNewestPendingMagicLink({
              collection: options.magicLinkTokensSlug,
              email: String(user.email),
              options,
              payload,
              req,
            })

            return await finish()
          }

          const { maxLifetimeSeconds, validitySeconds } = magicLinkTokenLifetime(options)

          const token = await signMagicLinkToken(
            { applicationContext, email: String(user.email) },
            {
              expirationSeconds: maxLifetimeSeconds,
              secret: payload.secret,
              validitySeconds,
            },
          )

          // Only the hash is persisted: a leaked database must not yield a
          // usable login link.
          await asLoosePayload(payload).create({
            collection: options.magicLinkTokensSlug,
            data: {
              ...(applicationContext ? { applicationContext } : {}),
              email: String(user.email),
              expiresAt: new Date(Date.now() + validitySeconds * 1000).toISOString(),
              tokenHash: hashToken(token),
              user: userId,
            },
            req,
          })

          const url = buildMagicLinkUrl({ context: applicationContext, options, req, token })
          const emailConfig = resolveEmailConfig(options, applicationContext)
          const language = resolveRequestLanguage(req, emailConfig.branding?.locale)
          const firstName = typeof user.firstName === 'string' ? user.firstName : undefined

          const { html, subject, text } = await buildMagicLinkEmail(options, {
            context: applicationContext,
            email: String(user.email),
            language,
            recipientName: firstName,
            url,
          })

          // Awaited on purpose: v0.2.0 fired this off with `void`, which lets a
          // serverless runtime freeze the function before the mail was sent.
          await payload.sendEmail({
            from: resolveEmailFrom(emailConfig),
            html,
            subject,
            text,
            to: String(user.email),
          })

          payload.logger.info({ userId }, 'Magic link sent')
        } catch (error) {
          // Never surface mail/database failures: the response must stay
          // identical for every input.
          payload.logger.error(
            { emailRef: emailReference(email), err: error },
            'Magic link request failed',
          )
        }

        return await finish()
      },
      method: 'post',
      path: '/auth/magic-link/request',
    },
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req

        const ipLimit = await consumeRateLimit({
          collection: options.rateLimitSlug,
          enabled: options.rateLimit.enabled,
          identifier: `magic-link:verify:${getClientIdentifier(req, clientIpOptions)}`,
          max: options.rateLimit.magicLinkVerifyPerIp.max,
          payload,
          req,
          windowSeconds: options.rateLimit.magicLinkVerifyPerIp.windowSeconds,
        })

        if (!ipLimit.allowed) {
          return authJson(
            { error: 'Too many requests. Please try again later.' },
            { headers: rateLimitHeaders(ipLimit), status: 429 },
          )
        }

        let body: { token?: unknown }
        try {
          body = (await req.json!()) as { token?: unknown }
        } catch {
          return authJson({ error: 'Invalid request body' }, { status: 400 })
        }

        const tokenError = validateToken(body?.token, 'token')
        if (tokenError) {
          return authJson({ error: tokenError }, { status: 400 })
        }

        const token = body.token as string

        try {
          const claims = await verifyMagicLinkToken(token, payload.secret)

          // Atomic, single-use consumption. The conditional update only matches
          // a token that is unconsumed and unexpired, so two parallel clicks on
          // the same link cannot both create a session — and the link stays
          // dead after a logout, unlike v0.2.0 where the one-time flag lived on
          // the session document.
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

          const record = consumed as {
            applicationContext?: string
            email?: string
            user?: { id: number | string } | number | string
          } | null

          if (!record) {
            payload.logger.warn(
              { jti: claims.jti },
              'Magic link rejected: unknown, used or expired',
            )
            return authJson(GENERIC_MAGIC_LINK_ERROR, { status: 401 })
          }

          // The user comes from the token record, never from the token claims.
          const userId =
            typeof record.user === 'object' && record.user !== null ?
              String(record.user.id)
            : String(record.user)

          const user = await asLoosePayload(payload).findByID({
            id: userId,
            collection: options.usersSlug,
            depth: 1,
            overrideAccess: true,
            req,
          })

          const currentEmail = normalizeEmail(user.email)

          // The address on the token must still be the address of the account.
          // Otherwise a link that was emailed to an address the account no
          // longer owns (e.g. after the address was changed following a
          // compromise) would still burn a session for it.
          if (!currentEmail || currentEmail !== normalizeEmail(record.email)) {
            payload.logger.warn(
              { emailRef: emailReference(normalizeEmail(record.email)), userId },
              'Magic link rejected: the account email changed since the link was issued',
            )
            return authJson(GENERIC_MAGIC_LINK_ERROR, { status: 401 })
          }

          // Access rules may have changed between request and click. This runs
          // the full rule set (`allowedRoles`, `allowedDomains`, `isAllowed`).
          const access = await isLoginAllowedForUser({
            context:
              typeof record.applicationContext === 'string' ? record.applicationContext : undefined,
            email: currentEmail,
            method: 'magic-link-verify',
            options,
            payload,
            req,
            user: user as unknown as Record<string, unknown>,
          })

          if (!access.allowed) {
            payload.logger.warn(
              { reason: access.reason, userId },
              'Magic link rejected by access rules',
            )
            return authJson(GENERIC_MAGIC_LINK_ERROR, { status: 401 })
          }

          // `magicLink.allowUser` is re-evaluated here as well: it may depend on
          // state that changed between requesting and clicking the link.
          if (options.magicLink.allowUser) {
            const allowed = await options.magicLink.allowUser({
              context:
                typeof record.applicationContext === 'string' ?
                  record.applicationContext
                : undefined,
              email: currentEmail,
              payload,
              req,
              user: user as unknown as Record<string, unknown>,
            })

            if (!allowed) {
              payload.logger.warn({ userId }, 'Magic link rejected by allowUser guard')
              return authJson(GENERIC_MAGIC_LINK_ERROR, { status: 401 })
            }
          }

          const session = await issuePayloadSession({
            loginMethod: 'magic-link-verify',
            payload,
            req,
            respectLockout: options.accountLockout.blockPasswordlessLogins,
            userId,
            usersSlug: options.usersSlug,
          })

          const needsOnboarding =
            options.enableOnboarding &&
            (!user.firstName || !user.lastName || !user.onboardingComplete)

          payload.logger.info(
            { clientIp: getClientIp(req, clientIpOptions), userId },
            'Magic link verification successful',
          )

          return authJson(
            {
              needsOnboarding,
              user: { id: userId, email: user.email },
            },
            { cookies: [session.cookie], status: 200 },
          )
        } catch (error) {
          payload.logger.warn({ err: error }, 'Magic link verification failed')
          return authJson(GENERIC_MAGIC_LINK_ERROR, { status: 401 })
        }
      },
      method: 'post',
      path: '/auth/magic-link/verify',
    },
  ]
}
