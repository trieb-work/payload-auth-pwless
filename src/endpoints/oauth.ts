import type { Endpoint, PayloadRequest } from 'payload'

import { createHash, randomBytes, timingSafeEqual } from 'crypto'

import type { MagicLinkAllowUserArgs, ResolvedAuthPluginOptions } from '../types.js'

import { resolveMicrosoftCredentials } from '../types.js'
import { evaluateAccess } from '../utilities/access.js'
import { authJson, getRequestCookie } from '../utilities/cookies.js'
import { getClientIp } from '../utilities/getClientIp.js'
import { asLoosePayload } from '../utilities/loosePayload.js'
import {
  deriveOidcNonce,
  microsoftAuthorizationUrl,
  MicrosoftGuestNotAllowedError,
  microsoftTokenUrl,
  verifyMicrosoftIdToken,
} from '../utilities/microsoftIdToken.js'
import { issuePayloadSession } from '../utilities/nativeSession.js'
import { generateUnusablePassword } from '../utilities/passwords.js'
import { emailReference } from '../utilities/rateLimiter.js'
import {
  getOnboardingPath,
  isSafeRedirectPath,
  resolveTrustedOrigin,
} from '../utilities/requestOrigin.js'
import { generateOAuthNonce, signOAuthState, verifyOAuthState } from '../utilities/tokens.js'

/** Cookie that binds an OAuth `state` to the browser that started the flow. */
const OAUTH_STATE_COOKIE = 'payload-auth-oauth-state'

/** OAuth `state` values are valid for 10 minutes. */
const OAUTH_STATE_TTL_SECONDS = 600

function buildStateCookie(value: string, options: ResolvedAuthPluginOptions): string {
  const secure = options.cookieSecure ? 'Secure; ' : ''
  return `${OAUTH_STATE_COOKIE}=${value}; HttpOnly; ${secure}SameSite=Lax; Path=${options.apiRoute}/auth/oauth; Max-Age=${OAUTH_STATE_TTL_SECONDS}`
}

function buildExpiredStateCookie(options: ResolvedAuthPluginOptions): string {
  const secure = options.cookieSecure ? 'Secure; ' : ''
  return `${OAUTH_STATE_COOKIE}=; HttpOnly; ${secure}SameSite=Lax; Path=${options.apiRoute}/auth/oauth; Max-Age=0`
}

/**
 * Constant-time comparison for the OAuth nonce.
 */
function noncesMatch(provided: null | string | undefined, expected: null | string): boolean {
  if (!provided || !expected || provided.length !== expected.length) {
    return false
  }

  try {
    return timingSafeEqual(Buffer.from(provided), Buffer.from(expected))
  } catch {
    return false
  }
}

function redirectResponse(location: string, cookies: string[] = []): Response {
  const headers = new Headers({ 'Cache-Control': 'no-store', Location: location })

  for (const cookie of cookies) {
    headers.append('Set-Cookie', cookie)
  }

  return new Response(null, { headers, status: 302 })
}

/**
 * OAuth provider configuration.
 */
interface OAuthProviderConfig {
  /** Microsoft: accept B2B guest accounts. */
  allowGuests?: boolean
  authorizationUrl: string
  clientId: string
  clientSecret: string
  /**
   * Set for OpenID Connect providers whose identity comes from the validated ID
   * token of the token response instead of a user-info request.
   */
  oidcTenantId?: string
  scopes: string[]
  /** Whether the provider returns a verifiable `email_verified` claim. */
  supportsPKCE: boolean
  tokenUrl: string
  userInfoUrl?: string
}

/**
 * Provider configurations from plugin options with env var fallbacks.
 */
function getProviderConfig(
  provider: string,
  options: ResolvedAuthPluginOptions,
): null | OAuthProviderConfig {
  switch (provider) {
    case 'facebook': {
      const clientId =
        options.oauth.providers?.facebook?.clientId || process.env.FACEBOOK_OAUTH_CLIENT_ID
      const clientSecret =
        options.oauth.providers?.facebook?.clientSecret || process.env.FACEBOOK_OAUTH_CLIENT_SECRET
      if (!clientId || !clientSecret) {
        return null
      }
      return {
        authorizationUrl: 'https://www.facebook.com/v19.0/dialog/oauth',
        clientId,
        clientSecret,
        scopes: ['email', 'public_profile'],
        supportsPKCE: false,
        tokenUrl: 'https://graph.facebook.com/v19.0/oauth/access_token',
        userInfoUrl: 'https://graph.facebook.com/v19.0/me?fields=id,name,email',
      }
    }
    case 'google': {
      const clientId =
        options.oauth.providers?.google?.clientId || process.env.GOOGLE_OAUTH_CLIENT_ID
      const clientSecret =
        options.oauth.providers?.google?.clientSecret || process.env.GOOGLE_OAUTH_CLIENT_SECRET
      if (!clientId || !clientSecret) {
        return null
      }
      return {
        authorizationUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
        clientId,
        clientSecret,
        scopes: [
          'https://www.googleapis.com/auth/userinfo.email',
          'https://www.googleapis.com/auth/userinfo.profile',
          'openid',
        ],
        supportsPKCE: true,
        tokenUrl: 'https://oauth2.googleapis.com/token',
        userInfoUrl: 'https://www.googleapis.com/oauth2/v3/userinfo',
      }
    }
    case 'microsoft': {
      const credentials = resolveMicrosoftCredentials(options.oauth)
      if (!credentials?.tenantId) {
        return null
      }
      return {
        allowGuests: credentials.allowGuests === true,
        authorizationUrl: microsoftAuthorizationUrl(credentials.tenantId),
        clientId: credentials.clientId,
        clientSecret: credentials.clientSecret,
        oidcTenantId: credentials.tenantId,
        scopes: ['openid', 'profile', 'email'],
        supportsPKCE: true,
        tokenUrl: microsoftTokenUrl(credentials.tenantId),
      }
    }
    default:
      return null
  }
}

/**
 * Whether a verified provider email may link to an existing account: the
 * provider's own `linkByEmail` wins over the global `oauth.linkByEmail`.
 *
 * Microsoft fails closed: its `email` claim is documented as mutable and
 * admin-settable, so only an explicit `providers.microsoft.linkByEmail: true`
 * enables linking there. The global flag (typically opted into for Google's
 * `email_verified`) does not apply to it.
 */
function linkByEmailEnabled(provider: string, options: ResolvedAuthPluginOptions): boolean {
  const providers = options.oauth.providers as
    Record<string, { linkByEmail?: boolean } | undefined> | undefined
  const perProvider = providers?.[provider]?.linkByEmail

  if (provider === 'microsoft') {
    return perProvider === true
  }

  return perProvider ?? options.oauth.linkByEmail
}

interface OAuthProfile {
  /** Names of relevant claims that were present (diagnostics, no values). */
  claimPresence?: Record<string, boolean>
  email?: string
  /**
   * Whether the provider *verified* the address. Only a verified address may be
   * used to link a social identity to an existing account.
   */
  emailVerified: boolean
  name?: string
  providerId: string
}

/**
 * Fetches the user profile from the OAuth provider.
 */
async function fetchOAuthProfile(
  provider: string,
  accessToken: string,
  config: OAuthProviderConfig,
): Promise<OAuthProfile> {
  if (!config.userInfoUrl) {
    throw new Error(`Provider ${provider} has no user info endpoint`)
  }

  const response = await fetch(config.userInfoUrl, {
    headers: { Authorization: `Bearer ${accessToken}` },
  })

  if (!response.ok) {
    throw new Error(`Failed to fetch user info from ${provider}`)
  }

  const data = await response.json()

  switch (provider) {
    case 'facebook':
      return {
        email: data.email,
        // Facebook does NOT return an `email_verified` claim. v0.2.0 assumed
        // `true` here, which allowed taking over an existing account by
        // registering the victim's address with a Facebook profile.
        name: data.name,
        emailVerified: false,
        providerId: data.id,
      }
    case 'google':
      return {
        name: data.name,
        email: data.email,
        emailVerified: data.email_verified === true,
        providerId: data.sub,
      }
    default:
      throw new Error(`Unknown provider: ${provider}`)
  }
}

/** PKCE: random `code_verifier` and its S256 challenge. */
function createPkcePair(): { challenge: string; verifier: string } {
  const verifier = randomBytes(32).toString('base64url')
  const challenge = createHash('sha256').update(verifier).digest('base64url')
  return { challenge, verifier }
}

/** Plugin configurations that already got the "guests undetectable" warning. */
const guestDetectionWarned = new WeakSet<object>()

/**
 * Creates the OAuth endpoints:
 * - GET /api/auth/oauth/:provider           — redirects to the provider
 * - GET /api/auth/oauth/:provider/callback  — handles the callback
 *
 * Hardening over v0.2.0:
 * - PKCE (`S256`) where the provider supports it. The `code_verifier` travels
 *   inside the signed (not encrypted) `state` JWT, so anyone who can read the
 *   state - e.g. from the callback URL - can read the verifier. PKCE therefore
 *   adds no protection against an attacker who intercepts both `code` and
 *   `state`; it only binds the code exchange to the request that started it.
 *   Redeeming a code additionally requires the `client_secret`, and the state
 *   is bound to the initiating browser by a nonce cookie.
 * - All URLs are built from the trusted origin (allowlist), never from the
 *   request's `Host` header.
 * - No account is created unless `oauth.autoCreateUsers` is explicitly enabled,
 *   and `access.allowedRoles`/`allowedDomains` plus an optional `allowUser`
 *   guard decide whether an existing account may sign in this way.
 * - An unverified provider email never links to an existing account; it can
 *   only ever match an account that is already linked to that provider
 *   identity. A verified email links to an existing account only when
 *   `oauth.linkByEmail` is enabled, and only after the access rules accepted
 *   the login.
 */
export function createOAuthEndpoints(options: ResolvedAuthPluginOptions): Endpoint[] {
  const contextNames = Object.keys(options.contexts)

  /**
   * Redirects to the login page with an error code. The state cookie is expired
   * by default; pass `keepStateCookie` for failures that are reported *before*
   * the state was verified (see the callback), where the request is not proven
   * to belong to the in-progress login.
   */
  function failureRedirect(
    req: PayloadRequest,
    error: string,
    { keepStateCookie = false }: { keepStateCookie?: boolean } = {},
  ): Response {
    return redirectResponse(
      `${resolveTrustedOrigin(req, options)}/login?error=${error}`,
      keepStateCookie ? [] : [buildExpiredStateCookie(options)],
    )
  }

  return [
    // === OAuth Initiate ===
    {
      handler: async (req: PayloadRequest) => {
        const provider = (req.routeParams as { provider?: string })?.provider
        if (!provider) {
          return authJson({ error: 'Provider is required' }, { status: 400 })
        }

        const config = getProviderConfig(provider, options)
        if (!config) {
          return authJson({ error: `Provider ${provider} not configured` }, { status: 404 })
        }

        const origin = resolveTrustedOrigin(req, options)
        const url = new URL(req.url || '', origin)
        const appContext = url.searchParams.get('context') || options.defaultContext || ''
        const requestedReturnUrl = url.searchParams.get('returnUrl') || options.adminRoute
        const returnUrl =
          isSafeRedirectPath(requestedReturnUrl) ? requestedReturnUrl : options.adminRoute

        const pkce = config.supportsPKCE ? createPkcePair() : undefined

        // The nonce ties the state to this browser: without it, an attacker can
        // hand a victim the callback URL of the attacker's own account and sign
        // the victim into it (login CSRF).
        const nonce = generateOAuthNonce()

        const state = await signOAuthState(
          {
            appContext,
            codeVerifier: pkce?.verifier,
            nonce,
            provider,
            returnUrl,
          },
          req.payload.secret,
        )

        const params = new URLSearchParams({
          client_id: config.clientId,
          redirect_uri: `${origin}${options.apiRoute}/auth/oauth/${provider}/callback`,
          response_type: 'code',
          scope: config.scopes.join(' '),
          state,
        })

        if (pkce) {
          params.set('code_challenge', pkce.challenge)
          params.set('code_challenge_method', 'S256')
        }

        if (config.oidcTenantId) {
          // OpenID Connect: the ID token must echo this nonce.
          params.set('nonce', deriveOidcNonce(nonce))
          params.set('response_mode', 'query')
        }

        // Built by hand instead of `Response.redirect` because a constructed
        // redirect has immutable headers and could not carry the nonce cookie.
        return redirectResponse(`${config.authorizationUrl}?${params.toString()}`, [
          buildStateCookie(nonce, options),
        ])
      },
      method: 'get',
      path: '/auth/oauth/:provider',
    },

    // === OAuth Callback ===
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req
        const provider = (req.routeParams as { provider?: string })?.provider
        if (!provider) {
          return authJson({ error: 'Provider is required' }, { status: 400 })
        }

        const config = getProviderConfig(provider, options)
        if (!config) {
          return authJson({ error: `Provider ${provider} not configured` }, { status: 404 })
        }

        const origin = resolveTrustedOrigin(req, options)
        const url = new URL(req.url || '', origin)
        const code = url.searchParams.get('code')
        const state = url.searchParams.get('state')
        const error = url.searchParams.get('error')

        // Every rejection up to and including the nonce check runs before the
        // state is proven to belong to this browser, so anyone can reach it with
        // a crafted link (`?error=x`, `?code=x&state=garbage`, or a validly signed
        // state from the attacker's own authorize call). None of them may expire
        // the state cookie: a victim who follows such a link while a login is in
        // progress would otherwise lose the nonce and see the genuine callback
        // fail. Keeping it is harmless: the cookie is HttpOnly, path-scoped,
        // expires after OAUTH_STATE_TTL_SECONDS, is overwritten by the next
        // authorize request and is useless without a validly signed state. It is
        // expired only once the nonce matched.
        if (error) {
          payload.logger.warn({ error, provider }, 'OAuth error from provider')
          return failureRedirect(req, 'oauth_failed', { keepStateCookie: true })
        }

        if (!code || !state) {
          return failureRedirect(req, 'missing_params', { keepStateCookie: true })
        }

        let stateData: {
          appContext?: string
          codeVerifier?: string
          nonce?: string
          provider: string
          returnUrl: string
        }
        try {
          const parsed = await verifyOAuthState(state, payload.secret)

          if (parsed.provider !== provider) {
            return failureRedirect(req, 'invalid_state', { keepStateCookie: true })
          }

          // The state must belong to this browser.
          if (!noncesMatch(getRequestCookie(req, OAUTH_STATE_COOKIE), parsed.nonce ?? null)) {
            payload.logger.warn(
              { provider },
              'OAuth callback rejected: state is not bound to this browser',
            )
            return failureRedirect(req, 'invalid_state', { keepStateCookie: true })
          }

          const ctx =
            contextNames.includes(parsed.appContext ?? '') ?
              parsed.appContext
            : options.defaultContext
          const returnUrl =
            isSafeRedirectPath(parsed.returnUrl) ? parsed.returnUrl : options.adminRoute

          stateData = { ...parsed, appContext: ctx, returnUrl }
        } catch {
          return failureRedirect(req, 'invalid_state', { keepStateCookie: true })
        }

        try {
          const tokenBody = new URLSearchParams({
            client_id: config.clientId,
            client_secret: config.clientSecret,
            code,
            grant_type: 'authorization_code',
            redirect_uri: `${origin}${options.apiRoute}/auth/oauth/${provider}/callback`,
          })

          if (config.supportsPKCE && stateData.codeVerifier) {
            tokenBody.set('code_verifier', stateData.codeVerifier)
          }

          const tokenResponse = await fetch(config.tokenUrl, {
            body: tokenBody,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            method: 'POST',
          })

          if (!tokenResponse.ok) {
            throw new Error(`Token exchange failed: ${tokenResponse.status}`)
          }

          const tokenData = await tokenResponse.json()

          let profile: OAuthProfile

          if (config.oidcTenantId) {
            // The identity comes from the ID token that the token endpoint
            // returned over TLS; it is still fully validated (signature, iss,
            // aud, tid, exp/nbf, nonce). No access token is used.
            if (typeof tokenData.id_token !== 'string' || !tokenData.id_token) {
              throw new Error('Token exchange returned no ID token')
            }

            const identity = await verifyMicrosoftIdToken({
              allowGuests: config.allowGuests,
              clientId: config.clientId,
              expectedNonce: deriveOidcNonce(stateData.nonce ?? ''),
              idToken: tokenData.id_token,
              tenantId: config.oidcTenantId,
            })

            if (identity.guestDetection === 'undetermined' && !config.allowGuests) {
              if (!guestDetectionWarned.has(options)) {
                guestDetectionWarned.add(options)
                payload.logger.warn(
                  { provider },
                  'Microsoft ID token carries neither the "acct" nor the "idp" claim: B2B guests cannot be told apart from tenant members and are NOT rejected. Add the optional claim "acct" to the ID token in the app registration (Token configuration) to enable guest rejection.',
                )
              }
            }

            profile = {
              name: identity.name,
              claimPresence: { ...identity.claimPresence },
              email: identity.email,
              emailVerified: identity.emailVerified,
              providerId: identity.providerId,
            }
          } else {
            const accessToken = tokenData.access_token

            if (typeof accessToken !== 'string' || !accessToken) {
              throw new Error('Token exchange returned no access token')
            }

            profile = await fetchOAuthProfile(provider, accessToken, config)
          }

          const profileEmail =
            typeof profile.email === 'string' && profile.email ? profile.email : undefined

          // Match an already linked social identity first. This is the only
          // match that is safe for an unverified email, and it does not need an
          // email at all (a Microsoft member may have no `email` claim).
          const bySocial = await asLoosePayload(payload).find({
            collection: options.usersSlug,
            depth: 1,
            limit: 1,
            where: {
              'socialAccounts.provider': { equals: provider },
              'socialAccounts.providerId': { equals: profile.providerId },
            },
          })

          // For an already linked identity the stored address feeds the access
          // rules unless the provider verified its address: an unverified
          // provider email (e.g. Microsoft `email` without `xms_edov`) is
          // mutable and must not change what the access rules see.
          const linkedEmail = bySocial.docs[0]?.email
          const storedEmail =
            typeof linkedEmail === 'string' && linkedEmail ? linkedEmail : undefined
          const resolvedEmail =
            bySocial.docs[0] ?
              profile.emailVerified && profileEmail ?
                profileEmail
              : storedEmail
            : profileEmail

          if (!resolvedEmail) {
            if (bySocial.docs[0] && profileEmail) {
              // The identity is linked, but the local account has no stored
              // address and the provider's address is unverified, so it must
              // not feed the access rules. Not a missing claim.
              payload.logger.warn(
                {
                  claims: profile.claimPresence,
                  provider,
                  reason: 'linked_user_without_stored_email_and_unverified_provider_email',
                  userId: String(bySocial.docs[0].id),
                },
                'OAuth login rejected: the linked account has no stored email and the provider email is unverified',
              )
            } else {
              payload.logger.warn(
                { claims: profile.claimPresence, provider, reason: 'provider_email_missing' },
                'OAuth profile without email rejected',
              )
            }
            return failureRedirect(req, 'email_missing')
          }

          const normalizedEmail = resolvedEmail.toLowerCase().trim()
          const emailRef = emailReference(payload.secret, normalizedEmail)

          let user = bySocial.docs[0]
          // Set when the login matched an existing account only by its email
          // address; the provider identity is attached to it *after* the access
          // rules accepted the login (see below).
          let linkIdentity = false

          if (!user && profile.emailVerified && profileEmail) {
            const byEmail = await asLoosePayload(payload).find({
              collection: options.usersSlug,
              depth: 1,
              limit: 1,
              where: { email: { equals: normalizedEmail } },
            })

            const candidate = byEmail.docs[0]

            if (candidate) {
              // Linking on a provider-verified email is an account takeover
              // vector (recycled addresses, workspace domains), so it is opt-in.
              if (!linkByEmailEnabled(provider, options)) {
                payload.logger.warn(
                  { emailRef, provider, userId: String(candidate.id) },
                  'OAuth login rejected: an account with this email exists but is not linked to this provider (linkByEmail is off for this provider)',
                )
                return failureRedirect(req, 'not_allowed')
              }

              user = candidate
              linkIdentity = true
            }
          } else if (!user && !profile.emailVerified) {
            payload.logger.warn(
              { emailRef, provider },
              'OAuth login with unverified email cannot be linked to an existing account',
            )
          }

          if (!user) {
            // Creating an account needs a *verified* address. Facebook does not
            // return `email_verified` at all, so a Facebook signup can never
            // create an account by itself; it can still log in to an account
            // that is already linked to that provider identity.
            if (!profile.emailVerified) {
              payload.logger.warn(
                { claims: profile.claimPresence, emailRef, provider },
                'OAuth auto-create rejected: provider email is not verified',
              )
              return failureRedirect(req, 'email_unverified')
            }

            if (!options.oauth.autoCreateUsers) {
              payload.logger.warn(
                { emailRef, provider },
                'OAuth login for unknown user rejected (autoCreateUsers disabled)',
              )
              return failureRedirect(req, 'not_allowed')
            }

            // Access rules run *before* the account is created: a domain
            // allowlist or an `isAllowed` callback must be able to refuse an
            // address without leaving a provisioned account behind.
            const prospective = await evaluateAccess({
              context: stateData.appContext,
              email: normalizedEmail,
              method: 'oauth',
              options,
              payload,
              req,
              user: { email: normalizedEmail },
            })

            if (!prospective.allowed) {
              payload.logger.warn(
                { emailRef, provider, reason: prospective.reason },
                'OAuth account creation denied by access rules',
              )
              return failureRedirect(req, 'not_allowed')
            }

            // `allowUser` must also be able to refuse a brand-new account, so it
            // runs for the prospective user before anything is persisted.
            if (options.oauth.allowUser) {
              const allowedToCreate = await options.oauth.allowUser({
                context: stateData.appContext,
                email: normalizedEmail,
                payload,
                req,
                user: { email: normalizedEmail },
              } satisfies MagicLinkAllowUserArgs)

              if (!allowedToCreate) {
                payload.logger.warn(
                  { emailRef, provider },
                  'OAuth account creation denied by allowUser guard',
                )
                return failureRedirect(req, 'not_allowed')
              }
            }

            const data: Record<string, unknown> = {
              email: normalizedEmail,
              password: generateUnusablePassword(),
              socialAccounts: [
                { email: normalizedEmail, provider, providerId: profile.providerId },
              ],
            }

            if (contextNames.length > 0 && stateData.appContext) {
              data.applicationContext = stateData.appContext
            }

            user = await asLoosePayload(payload).create({
              collection: options.usersSlug,
              data,
            })

            payload.logger.info({ provider, userId: String(user.id) }, 'New user created via OAuth')
          }

          // Access rules apply to OAuth logins as well.
          const decision = await evaluateAccess({
            context: stateData.appContext,
            email: normalizedEmail,
            method: 'oauth',
            options,
            payload,
            req,
            user: user as unknown as Record<string, unknown>,
          })

          if (!decision.allowed) {
            payload.logger.warn(
              { provider, reason: decision.reason, userId: String(user.id) },
              'OAuth login denied by access rules',
            )
            return failureRedirect(req, 'not_allowed')
          }

          if (options.oauth.allowUser) {
            const allowed = await options.oauth.allowUser({
              context: stateData.appContext,
              email: normalizedEmail,
              payload,
              req,
              user: user as unknown as Record<string, unknown>,
            } satisfies MagicLinkAllowUserArgs)

            if (!allowed) {
              payload.logger.warn({ provider }, 'OAuth login denied by allowUser guard')
              return failureRedirect(req, 'not_allowed')
            }
          }

          const session = await issuePayloadSession({
            loginMethod: 'oauth',
            payload,
            req,
            respectLockout: options.accountLockout.blockPasswordlessLogins,
            userId: String(user.id),
            usersSlug: options.usersSlug,
          })

          // Only now, with the login accepted by the access rules and `allowUser`
          // *and* the session issued, is the provider identity attached to the
          // existing account. A denied or failed login (a locked account, a
          // throwing `beforeLogin` hook) must not leave a persistent link behind.
          if (linkIdentity) {
            const existingAccounts = (user.socialAccounts as Array<Record<string, unknown>>) || []

            await asLoosePayload(payload).update({
              id: String(user.id),
              collection: options.usersSlug,
              data: {
                socialAccounts: [
                  ...existingAccounts,
                  { email: normalizedEmail, provider, providerId: profile.providerId },
                ],
              },
            })

            payload.logger.info(
              { provider, userId: String(user.id) },
              'Social account linked to existing user',
            )
          }

          // Internal read of the account that just signed in. Local API reads
          // already default to `overrideAccess: true`; it is stated explicitly so
          // a collection-level `read` rule can never break a completed login.
          // A missing document throws (`disableErrors` is off), which the
          // surrounding catch turns into an `oauth_failed` redirect.
          const refreshedUser = await asLoosePayload(payload).findByID({
            id: String(user.id),
            collection: options.usersSlug,
            depth: 0,
            overrideAccess: true,
          })

          const needsOnboarding =
            options.enableOnboarding &&
            (!refreshedUser.firstName ||
              !refreshedUser.lastName ||
              !refreshedUser.onboardingComplete)

          const onboardingPath =
            needsOnboarding ?
              getOnboardingPath(options, stateData.appContext, req.headers?.get?.('host'))
            : undefined

          const redirectUrl =
            onboardingPath ?
              `${onboardingPath}?step=onboarding`
            : stateData.returnUrl || options.adminRoute

          const headers = new Headers()
          headers.set('Cache-Control', 'no-store')
          headers.set('Location', `${origin}${redirectUrl}`)
          headers.append('Set-Cookie', session.cookie)
          headers.append('Set-Cookie', buildExpiredStateCookie(options))

          payload.logger.info(
            { clientIp: getClientIp(req), provider, userId: String(user.id) },
            'OAuth login successful',
          )

          return new Response(null, { headers, status: 302 })
        } catch (error) {
          if (error instanceof MicrosoftGuestNotAllowedError) {
            payload.logger.warn(
              { detectedBy: error.detectedBy, provider },
              'OAuth login rejected: B2B guest account (set allowGuests to accept guests)',
            )
            return failureRedirect(req, 'guest_not_allowed')
          }

          payload.logger.error({ err: error, provider }, 'OAuth callback failed')
          return failureRedirect(req, 'oauth_failed')
        }
      },
      method: 'get',
      path: '/auth/oauth/:provider/callback',
    },
  ]
}
