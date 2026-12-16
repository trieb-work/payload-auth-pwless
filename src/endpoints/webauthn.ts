import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server'
import type { Endpoint, Payload, PayloadRequest } from 'payload'

import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server'

import type { ResolvedAuthPluginOptions } from '../types.js'

import { CHALLENGE_COOKIE_NAME } from '../types.js'
import { isSessionUserForCollection } from '../utilities/access.js'
import {
  authJson,
  buildChallengeCookie,
  buildExpiredChallengeCookie,
  getRequestCookie,
  isTrustedOrigin,
} from '../utilities/cookies.js'
import {
  buildPasskeyAddedEmail,
  resolveEmailConfig,
  resolveEmailFrom,
} from '../utilities/emailTemplates.js'
import { getClientIdentifier, getClientIp } from '../utilities/getClientIp.js'
import {
  isLoginAllowedForUser,
  loadUserForAccessCheck,
  resolveRequestLanguage,
} from '../utilities/loginGuard.js'
import { asLoosePayload, type LooseDoc } from '../utilities/loosePayload.js'
import { issuePayloadSession } from '../utilities/nativeSession.js'
import { consumeRateLimit, rateLimitHeaders } from '../utilities/rateLimiter.js'
import { checkSessionFreshness } from '../utilities/sessionFreshness.js'
import {
  consumeChallenge,
  createChallenge,
  deleteChallenge,
} from '../utilities/webauthnChallenges.js'
import {
  DEFAULT_PASSKEY_NAME,
  fromBase64Url,
  isExpectedPasskeyUserHandle,
  isPasskeyCounterRegression,
  sanitizePasskeyName,
  toBase64Url,
  toWebAuthnTransports,
} from '../utilities/webauthnHelpers.js'
import { resolveWebAuthnRP } from '../utilities/webauthnRP.js'

/**
 * Every authentication failure returns this message, whether the credential is
 * unknown, expired or signed incorrectly, so the endpoint cannot be used to
 * discover which credentials or accounts exist.
 */
const AUTHENTICATION_FAILED = { error: 'Passkey authentication failed.' }

interface CredentialDoc extends LooseDoc {
  backedUp?: boolean
  counter?: number
  credentialID?: string
  deviceName?: string
  deviceType?: string
  lastUsedAt?: string
  publicKey?: string
  transports?: unknown
  user?: LooseDoc | number | string
}

/**
 * Returns true when the requesting user may view or manage credentials for the
 * given target user. Users can always manage their own credentials; the
 * `webauthn.canManageUser` option can extend this (e.g. for admin support
 * tooling).
 */
async function canManageCredentialsForUser(
  options: ResolvedAuthPluginOptions,
  reqUser: null | Record<string, unknown> | undefined,
  targetUserId: string,
): Promise<boolean> {
  if (!reqUser) {
    return false
  }

  if (String(reqUser.id) === String(targetUserId)) {
    return true
  }

  if (options.webauthn.canManageUser) {
    // Awaited and compared strictly: a callback written as `async` returns a
    // Promise, which is truthy — treating it as a grant would let anyone manage
    // anyone's passkeys.
    try {
      return (
        (await options.webauthn.canManageUser(
          reqUser as unknown as Record<string, unknown>,
          targetUserId,
        )) === true
      )
    } catch {
      return false
    }
  }

  return false
}

/**
 * Loads a credential by id. Payload's `findByID` throws a 404 `NotFound` for an
 * unknown id; that is mapped to `null` so the handlers can answer `404` instead
 * of falling into their generic `500` path.
 */
async function findCredentialById(
  payload: Payload,
  webauthnSlug: string,
  id: string,
): Promise<CredentialDoc | null> {
  try {
    const doc = await asLoosePayload(payload).findByID({
      id,
      collection: webauthnSlug,
      depth: 0,
    })

    return (doc as CredentialDoc | null) ?? null
  } catch (error) {
    if ((error as { status?: number } | null)?.status === 404) {
      return null
    }

    throw error
  }
}

/**
 * Creates the WebAuthn/Passkey endpoints:
 *
 * Registration (all require a session, an allowed role and a trusted origin):
 * - POST   /api/auth/webauthn/register-options
 * - POST   /api/auth/webauthn/register-verify
 * - POST   /api/auth/webauthn/has-credentials
 * - GET    /api/auth/webauthn/credentials
 * - PATCH  /api/auth/webauthn/credentials/:id
 * - DELETE /api/auth/webauthn/credentials/:id
 *
 * Login (public, usernameless, rate limited):
 * - POST /api/auth/webauthn/authenticate-options
 * - POST /api/auth/webauthn/authenticate-verify
 */
export function createWebAuthnEndpoints(
  options: ResolvedAuthPluginOptions,
  webauthnSlug: string,
): Endpoint[] {
  const originAllowlist = [...options.allowedOrigins, options.serverURL]

  function challengeCookie(id: number | string): string {
    return buildChallengeCookie({
      id,
      apiRoute: options.apiRoute,
      maxAgeSeconds: options.challengeTtlSeconds,
      secure: options.cookieSecure,
    })
  }

  function consumedCookie(): string {
    return buildExpiredChallengeCookie(options.cookieSecure, options.apiRoute)
  }

  const clientIpOptions = {
    forwardedForIndex: options.rateLimit.forwardedForIndex,
    headers: options.rateLimit.clientIpHeaders,
  }

  /**
   * Resolves the authenticated user, but only when the session actually belongs
   * to this plugin's users collection.
   *
   * Payload authenticates every auth collection through the same strategy list,
   * so `req.user` may be a document from another collection. With
   * `customIDType: 'number'` two collections can share an id, and trusting
   * `req.user.id` blindly would attach a credential to the wrong account.
   * Payload always sets `user.collection`, so this check is strict.
   */
  function sessionUser(req: PayloadRequest): null | Record<string, unknown> {
    return isSessionUserForCollection(req.user, options.usersSlug) ?
        (req.user as unknown as Record<string, unknown>)
      : null
  }

  async function countCredentialsForUser(
    payload: PayloadRequest['payload'],
    userId: number | string,
  ): Promise<number> {
    const result = await asLoosePayload(payload).count({
      collection: webauthnSlug,
      where: { user: { equals: userId } },
    })

    return result.totalDocs
  }

  /**
   * Step-up guard for passkey registration.
   *
   * A passkey is a permanent credential: it outlives the session, the logout
   * and the password. Adding one therefore requires a *recent* authentication
   * (default: session younger than `webauthn.registrationMaxSessionAgeSeconds`,
   * 10 minutes), so a stolen session cookie cannot be turned into permanent
   * access. Returns a response when re-authentication is required.
   */
  async function requireRecentAuthentication(
    req: PayloadRequest,
    userId: string,
  ): Promise<null | Response> {
    const freshness = await checkSessionFreshness({
      maxAgeSeconds: options.webauthn.registrationMaxSessionAgeSeconds,
      payload: req.payload,
      req,
      userId,
      usersSlug: options.usersSlug,
    })

    if (freshness.fresh) {
      return null
    }

    req.payload.logger.warn(
      { ageSeconds: freshness.ageSeconds, reason: freshness.reason, userId },
      'Passkey registration requires a recent authentication',
    )

    return authJson(
      {
        code: 'reauth_required',
        error: 'Please sign in again before adding a passkey.',
      },
      { status: 401 },
    )
  }

  return [
    // === Registration Options (authenticated) ===
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req
        const user = sessionUser(req)

        if (!user) {
          return authJson({ error: 'Authentication required' }, { status: 401 })
        }

        if (!isTrustedOrigin(req, originAllowlist)) {
          return authJson({ error: 'Untrusted origin' }, { status: 403 })
        }

        const userId = String(user.id)

        // A passkey is permanent: require a fresh authentication first.
        const reauth = await requireRecentAuthentication(req, userId)
        if (reauth) {
          return reauth
        }

        const registerLimit = await consumeRateLimit({
          collection: options.rateLimitSlug,
          enabled: options.rateLimit.enabled,
          identifier: `passkey:register:${userId}`,
          max: options.rateLimit.passkeyRegisterPerUser.max,
          payload,
          req,
          windowSeconds: options.rateLimit.passkeyRegisterPerUser.windowSeconds,
        })

        if (!registerLimit.allowed) {
          return authJson(
            { error: 'Too many requests. Please try again later.' },
            { headers: rateLimitHeaders(registerLimit), status: 429 },
          )
        }

        try {
          const freshUser = await asLoosePayload(payload).findByID({
            id: userId,
            collection: options.usersSlug,
            depth: 1,
          })

          // Only existing users that pass the access rules may add a passkey.
          // `depth: 1` populates relationship roles (e.g. `roles` → `roles`) so
          // `allowedRoles`/`isAllowed` can see them.
          const access = await isLoginAllowedForUser({
            email: String(freshUser.email),
            method: 'passkey-register',
            options,
            payload,
            req,
            user: freshUser as unknown as Record<string, unknown>,
          })

          if (!access.allowed) {
            payload.logger.warn(
              { reason: access.reason, userId },
              'Passkey registration denied by access rules',
            )
            return authJson({ error: 'Not allowed to register a passkey.' }, { status: 403 })
          }

          const existing = await asLoosePayload(payload).find({
            collection: webauthnSlug,
            depth: 0,
            limit: options.webauthn.maxPerUser + 1,
            where: { user: { equals: userId } },
          })

          if (existing.docs.length >= options.webauthn.maxPerUser) {
            return authJson(
              { error: `Maximum of ${options.webauthn.maxPerUser} passkeys reached.` },
              { status: 409 },
            )
          }

          const excludeCredentials = existing.docs.map((cred) => ({
            id: String((cred as CredentialDoc).credentialID),
            transports: toWebAuthnTransports((cred as CredentialDoc).transports) ?? [],
          }))

          const { rpID } = resolveWebAuthnRP(req, options)

          const registrationOptions = await generateRegistrationOptions({
            attestationType: 'none',
            authenticatorSelection: {
              // Discoverable credentials are what makes usernameless login
              // possible later on.
              requireResidentKey: true,
              residentKey: 'required',
              userVerification: options.webauthn.userVerification,
            },
            excludeCredentials,
            rpID,
            rpName: options.rpName,
            userDisplayName: String((freshUser.name as string | undefined) || freshUser.email),
            // The user handle is the encoded Payload user id, which lets the
            // login flow verify that the credential belongs to the account it
            // resolved from the credential document.
            userID: new TextEncoder().encode(userId),
            userName: String(freshUser.email),
          })

          const challenge = await createChallenge({
            type: 'registration',
            challenge: registrationOptions.challenge,
            collection: options.challengesSlug,
            payload,
            req,
            ttlSeconds: options.challengeTtlSeconds,
            userId,
          })

          return authJson(
            { options: registrationOptions },
            { cookies: [challengeCookie(challenge.id)] },
          )
        } catch (error) {
          payload.logger.error({ err: error }, 'WebAuthn registration options failed')
          return authJson({ error: 'Failed to generate options' }, { status: 500 })
        }
      },
      method: 'post',
      path: '/auth/webauthn/register-options',
    },

    // === Registration Verification (authenticated) ===
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req
        const user = sessionUser(req)

        if (!user) {
          return authJson({ error: 'Authentication required' }, { status: 401 })
        }

        if (!isTrustedOrigin(req, originAllowlist)) {
          return authJson({ error: 'Untrusted origin' }, { status: 403 })
        }

        let body: { deviceName?: unknown; response?: RegistrationResponseJSON }
        try {
          body = (await req.json!()) as typeof body
        } catch {
          return authJson({ error: 'Invalid request body' }, { status: 400 })
        }

        const attestation = body?.response
        const challengeId = getRequestCookie(req, CHALLENGE_COOKIE_NAME)

        if (!attestation || !challengeId) {
          return authJson({ error: 'Ceremony is missing or expired.' }, { status: 400 })
        }

        const userId = String(user.id)

        // The session may have aged past the step-up window between
        // `register-options` and this call, so the check is repeated here.
        const reauth = await requireRecentAuthentication(req, userId)
        if (reauth) {
          return reauth
        }

        // Consume first: a challenge is single-use even when the attestation
        // later fails verification.
        const challenge = await consumeChallenge({
          id: challengeId,
          type: 'registration',
          collection: options.challengesSlug,
          payload,
          req,
          userId,
        })

        if (!challenge) {
          payload.logger.warn({ userId }, 'WebAuthn registration rejected: unknown/used challenge')
          return authJson(
            { error: 'Ceremony is missing or expired.' },
            { cookies: [consumedCookie()], status: 400 },
          )
        }

        try {
          const { origin, rpID } = resolveWebAuthnRP(req, options)

          const verification = await verifyRegistrationResponse({
            expectedChallenge: challenge.challenge,
            expectedOrigin: origin,
            expectedRPID: rpID,
            requireUserVerification: options.webauthn.userVerification === 'required',
            response: attestation,
          })

          if (!verification.verified || !verification.registrationInfo) {
            return authJson(
              { error: 'Verification failed' },
              { cookies: [consumedCookie()], status: 400 },
            )
          }

          const { credential, credentialBackedUp, credentialDeviceType } =
            verification.registrationInfo

          const credentialCount = await countCredentialsForUser(payload, userId)

          if (credentialCount >= options.webauthn.maxPerUser) {
            return authJson(
              { error: `Maximum of ${options.webauthn.maxPerUser} passkeys reached.` },
              { cookies: [consumedCookie()], status: 409 },
            )
          }

          const deviceName = sanitizePasskeyName(body.deviceName, DEFAULT_PASSKEY_NAME)

          // The credential is bound to the *authenticated session user*. A
          // `userId` in the request body is deliberately ignored: trusting it
          // is what allowed attaching a passkey to a foreign account.
          await asLoosePayload(payload).create({
            collection: webauthnSlug,
            data: {
              backedUp: credentialBackedUp,
              counter: credential.counter,
              credentialID: credential.id,
              deviceName,
              deviceType: credentialDeviceType,
              lastUsedAt: new Date().toISOString(),
              publicKey: toBase64Url(credential.publicKey),
              transports: credential.transports ?? attestation.response.transports ?? [],
              user: userId,
            },
          })

          payload.logger.info({ credentialID: credential.id, userId }, 'Passkey registered')

          if (options.email.notifyOnPasskeyAdded !== false) {
            try {
              const freshUser = await asLoosePayload(payload).findByID({
                id: userId,
                collection: options.usersSlug,
                depth: 0,
              })

              const emailConfig = resolveEmailConfig(options, undefined)
              const language = resolveRequestLanguage(req, emailConfig.branding?.locale)
              const { html, subject, text } = buildPasskeyAddedEmail(options, {
                deviceName,
                language,
              })

              await payload.sendEmail({
                from: resolveEmailFrom(emailConfig),
                html,
                subject,
                text,
                to: String(freshUser.email),
              })
            } catch (error) {
              // A failed notification must never fail the registration itself.
              payload.logger.error({ err: error, userId }, 'Passkey notification email failed')
            }
          }

          return authJson({ verified: true }, { cookies: [consumedCookie()] })
        } catch (error) {
          payload.logger.error({ err: error, userId }, 'WebAuthn registration verification failed')
          return authJson(
            { error: 'Verification failed' },
            { cookies: [consumedCookie()], status: 400 },
          )
        }
      },
      method: 'post',
      path: '/auth/webauthn/register-verify',
    },

    // === Has Credentials (authenticated) ===
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req
        const user = sessionUser(req)

        if (!user) {
          return authJson({ error: 'Authentication required' }, { status: 401 })
        }

        try {
          const total = await countCredentialsForUser(payload, String(user.id))
          return authJson({ hasPasskey: total > 0 })
        } catch (error) {
          payload.logger.error({ err: error }, 'WebAuthn has-credentials check failed')
          return authJson({ error: 'Check failed' }, { status: 500 })
        }
      },
      method: 'post',
      path: '/auth/webauthn/has-credentials',
    },

    // === List Credentials (authenticated) ===
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req
        const user = sessionUser(req)

        if (!user) {
          return authJson({ error: 'Authentication required' }, { status: 401 })
        }

        try {
          const url = new URL(req.url || '/', options.serverURL)
          const targetUserId = url.searchParams.get('userId') || String(user.id)

          if (!(await canManageCredentialsForUser(options, user, targetUserId))) {
            return authJson({ error: 'Unauthorized' }, { status: 403 })
          }

          const result = await asLoosePayload(payload).find({
            collection: webauthnSlug,
            depth: 0,
            limit: options.webauthn.maxPerUser,
            where: { user: { equals: targetUserId } },
          })

          // Only metadata leaves the server — never the public key or the
          // credential id.
          const credentials = (result.docs as CredentialDoc[]).map((doc) => ({
            id: doc.id,
            backedUp: Boolean(doc.backedUp),
            createdAt: doc.createdAt,
            deviceName: doc.deviceName ?? DEFAULT_PASSKEY_NAME,
            deviceType: doc.deviceType,
            lastUsedAt: doc.lastUsedAt,
          }))

          return authJson({ credentials })
        } catch (error) {
          payload.logger.error({ err: error }, 'WebAuthn credentials list failed')
          return authJson({ error: 'Failed to list credentials' }, { status: 500 })
        }
      },
      method: 'get',
      path: '/auth/webauthn/credentials',
    },

    // === Rename Credential (authenticated, owner only) ===
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req
        const user = sessionUser(req)

        if (!user) {
          return authJson({ error: 'Authentication required' }, { status: 401 })
        }

        if (!isTrustedOrigin(req, originAllowlist)) {
          return authJson({ error: 'Untrusted origin' }, { status: 403 })
        }

        const id = req.routeParams?.id
        if (!id) {
          return authJson({ error: 'Credential ID is required' }, { status: 400 })
        }

        let body: { deviceName?: unknown }
        try {
          body = (await req.json!()) as typeof body
        } catch {
          return authJson({ error: 'Invalid request body' }, { status: 400 })
        }

        try {
          const existing = await findCredentialById(payload, webauthnSlug, id as string)

          if (!existing) {
            return authJson({ error: 'Credential not found' }, { status: 404 })
          }

          const ownerId =
            typeof existing.user === 'object' && existing.user !== null ?
              String(existing.user.id)
            : String(existing.user)

          if (!(await canManageCredentialsForUser(options, user, ownerId))) {
            return authJson({ error: 'Unauthorized' }, { status: 403 })
          }

          const deviceName = sanitizePasskeyName(body.deviceName, DEFAULT_PASSKEY_NAME)

          await asLoosePayload(payload).update({
            id: id as string,
            collection: webauthnSlug,
            data: { deviceName },
          })

          payload.logger.info({ credentialId: id, userId: user.id }, 'Passkey renamed')

          return authJson({ deviceName, renamed: true })
        } catch (error) {
          payload.logger.error({ err: error }, 'WebAuthn credential rename failed')
          return authJson({ error: 'Failed to rename credential' }, { status: 500 })
        }
      },
      method: 'patch',
      path: '/auth/webauthn/credentials/:id',
    },

    // === Delete Credential (authenticated, owner only) ===
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req
        const user = sessionUser(req)

        if (!user) {
          return authJson({ error: 'Authentication required' }, { status: 401 })
        }

        if (!isTrustedOrigin(req, originAllowlist)) {
          return authJson({ error: 'Untrusted origin' }, { status: 403 })
        }

        const id = req.routeParams?.id
        if (!id) {
          return authJson({ error: 'Credential ID is required' }, { status: 400 })
        }

        try {
          const existing = await findCredentialById(payload, webauthnSlug, id as string)

          if (!existing) {
            return authJson({ error: 'Credential not found' }, { status: 404 })
          }

          const ownerId =
            typeof existing.user === 'object' && existing.user !== null ?
              String(existing.user.id)
            : String(existing.user)

          if (!(await canManageCredentialsForUser(options, user, ownerId))) {
            return authJson({ error: 'Unauthorized' }, { status: 403 })
          }

          await asLoosePayload(payload).delete({
            id: id as string,
            collection: webauthnSlug,
          })

          payload.logger.info({ credentialId: id, userId: user.id }, 'Passkey deleted')

          return authJson({ deleted: true })
        } catch (error) {
          payload.logger.error({ err: error }, 'WebAuthn credential delete failed')
          return authJson({ error: 'Failed to delete credential' }, { status: 500 })
        }
      },
      method: 'delete',
      path: '/auth/webauthn/credentials/:id',
    },

    // === Authentication Options (public, usernameless) ===
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req

        const optionsLimit = await consumeRateLimit({
          collection: options.rateLimitSlug,
          enabled: options.rateLimit.enabled,
          identifier: `passkey:options:${getClientIdentifier(req, clientIpOptions)}`,
          max: options.rateLimit.passkeyOptionsPerIp.max,
          payload,
          req,
          windowSeconds: options.rateLimit.passkeyOptionsPerIp.windowSeconds,
        })

        if (!optionsLimit.allowed) {
          return authJson(
            { error: 'Too many requests. Please try again later.' },
            { headers: rateLimitHeaders(optionsLimit), status: 429 },
          )
        }

        try {
          const { rpID } = resolveWebAuthnRP(req, options)

          // No email and no allowCredentials on purpose: the browser offers the
          // discoverable passkeys it already holds for this RP. Taking an email
          // here would turn the endpoint into an account enumeration oracle.
          const authOptions = await generateAuthenticationOptions({
            rpID,
            userVerification: options.webauthn.userVerification,
          })

          const challenge = await createChallenge({
            type: 'authentication',
            challenge: authOptions.challenge,
            collection: options.challengesSlug,
            payload,
            req,
            ttlSeconds: options.challengeTtlSeconds,
          })

          return authJson({ options: authOptions }, { cookies: [challengeCookie(challenge.id)] })
        } catch (error) {
          payload.logger.error({ err: error }, 'WebAuthn authentication options failed')
          return authJson({ error: 'Failed to generate options' }, { status: 500 })
        }
      },
      method: 'post',
      path: '/auth/webauthn/authenticate-options',
    },

    // === Authentication Verification (public) ===
    {
      handler: async (req: PayloadRequest) => {
        const { payload } = req

        const verifyLimit = await consumeRateLimit({
          collection: options.rateLimitSlug,
          enabled: options.rateLimit.enabled,
          identifier: `passkey:verify:${getClientIdentifier(req, clientIpOptions)}`,
          max: options.rateLimit.passkeyAuthenticatePerIp.max,
          payload,
          req,
          windowSeconds: options.rateLimit.passkeyAuthenticatePerIp.windowSeconds,
        })

        if (!verifyLimit.allowed) {
          return authJson(
            { error: 'Too many requests. Please try again later.' },
            { headers: rateLimitHeaders(verifyLimit), status: 429 },
          )
        }

        let body: { response?: AuthenticationResponseJSON }
        try {
          body = (await req.json!()) as typeof body
        } catch {
          return authJson({ error: 'Invalid request body' }, { status: 400 })
        }

        const assertion = body?.response
        const challengeId = getRequestCookie(req, CHALLENGE_COOKIE_NAME)

        if (!assertion || !challengeId) {
          return authJson(AUTHENTICATION_FAILED, { status: 401 })
        }

        const challenge = await consumeChallenge({
          id: challengeId,
          type: 'authentication',
          collection: options.challengesSlug,
          payload,
          req,
        })

        if (!challenge) {
          payload.logger.warn('WebAuthn authentication rejected: unknown/used challenge')
          return authJson(AUTHENTICATION_FAILED, { cookies: [consumedCookie()], status: 401 })
        }

        try {
          const credResult = await asLoosePayload(payload).find({
            collection: webauthnSlug,
            depth: 1,
            limit: 1,
            where: { credentialID: { equals: assertion.id } },
          })

          const credDoc = credResult.docs[0] as CredentialDoc | undefined

          if (!credDoc) {
            payload.logger.warn({ credentialID: assertion.id }, 'Unknown passkey presented')
            return authJson(AUTHENTICATION_FAILED, { cookies: [consumedCookie()], status: 401 })
          }

          const { origin, rpID } = resolveWebAuthnRP(req, options)
          const storedCounter = Number(credDoc.counter ?? 0)

          const verification = await verifyAuthenticationResponse({
            credential: {
              id: String(credDoc.credentialID),
              counter: storedCounter,
              publicKey: fromBase64Url(String(credDoc.publicKey)),
              transports: toWebAuthnTransports(credDoc.transports) ?? [],
            },
            expectedChallenge: challenge.challenge,
            expectedOrigin: origin,
            expectedRPID: rpID,
            requireUserVerification: options.webauthn.userVerification === 'required',
            response: assertion,
          })

          if (!verification.verified) {
            return authJson(AUTHENTICATION_FAILED, { cookies: [consumedCookie()], status: 401 })
          }

          // The credential document decides who is logging in — never a value
          // from the request body.
          const owner =
            typeof credDoc.user === 'object' && credDoc.user !== null ?
              credDoc.user
            : await asLoosePayload(payload).findByID({
                id: String(credDoc.user),
                collection: options.usersSlug,
                depth: 1,
              })

          const ownerId = String(owner.id)

          // The credential's `user` field is only populated *one* level deep, so
          // a relationship role on the user (`roles` → `roles`) would still be a
          // raw id here. Re-read the account from the users collection to give
          // the access rules the same populated document every other login path
          // uses.
          const accessUser =
            (await loadUserForAccessCheck({
              payload,
              req,
              userId: ownerId,
              usersSlug: options.usersSlug,
            })) ?? (owner as unknown as Record<string, unknown>)

          // The user handle in the assertion must match the credential owner,
          // which also catches credentials that were moved between accounts.
          const presentedUserHandle = assertion.response?.userHandle

          if (
            presentedUserHandle !== undefined &&
            !isExpectedPasskeyUserHandle(presentedUserHandle, ownerId)
          ) {
            payload.logger.warn({ ownerId }, 'Passkey user handle mismatch rejected')
            return authJson(AUTHENTICATION_FAILED, { cookies: [consumedCookie()], status: 401 })
          }

          const { credentialBackedUp, credentialDeviceType, newCounter } =
            verification.authenticationInfo

          // A non-increasing counter indicates a cloned authenticator.
          if (isPasskeyCounterRegression(storedCounter, newCounter)) {
            payload.logger.warn(
              { credentialId: credDoc.id, newCounter, storedCounter },
              'Passkey counter regression rejected',
            )
            return authJson(AUTHENTICATION_FAILED, { cookies: [consumedCookie()], status: 401 })
          }

          // Access rules apply to passkey logins too: the passkey may belong to
          // a user who lost the role that granted access, or `isAllowed` may
          // refuse this login path specifically.
          const access = await isLoginAllowedForUser({
            email: String(accessUser.email ?? owner.email),
            method: 'passkey-login',
            options,
            payload,
            req,
            user: accessUser,
          })

          if (!access.allowed) {
            payload.logger.warn(
              { ownerId, reason: access.reason },
              'Passkey login denied by access rules',
            )
            return authJson(AUTHENTICATION_FAILED, { cookies: [consumedCookie()], status: 401 })
          }

          await asLoosePayload(payload).update({
            id: credDoc.id,
            collection: webauthnSlug,
            data: {
              backedUp: credentialBackedUp,
              counter: newCounter,
              deviceType: credentialDeviceType,
              lastUsedAt: new Date().toISOString(),
            },
          })

          const session = await issuePayloadSession({
            loginMethod: 'passkey-login',
            payload,
            req,
            respectLockout: options.accountLockout.blockPasswordlessLogins,
            userId: ownerId,
            usersSlug: options.usersSlug,
          })

          const needsOnboarding =
            options.enableOnboarding &&
            (!accessUser.firstName || !accessUser.lastName || !accessUser.onboardingComplete)

          payload.logger.info(
            { clientIp: getClientIp(req, clientIpOptions), userId: ownerId },
            'Passkey login successful',
          )

          return authJson(
            {
              needsOnboarding,
              user: { id: ownerId, email: accessUser.email ?? owner.email },
              verified: true,
            },
            { cookies: [session.cookie, consumedCookie()], status: 200 },
          )
        } catch (error) {
          payload.logger.warn({ err: error }, 'WebAuthn authentication verification failed')
          return authJson(AUTHENTICATION_FAILED, { cookies: [consumedCookie()], status: 401 })
        }
      },
      method: 'post',
      path: '/auth/webauthn/authenticate-verify',
    },
  ]
}

/** Re-exported for tests and for apps that clean up abandoned ceremonies. */
export { deleteChallenge }
