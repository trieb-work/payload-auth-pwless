import type { JWTPayload } from 'jose'

import { createHash, timingSafeEqual } from 'crypto'
import { createRemoteJWKSet, jwtVerify } from 'jose'

/**
 * Microsoft identity platform (Microsoft Entra ID) v2.0 endpoints and ID token
 * validation.
 *
 * Sources (Microsoft Learn, identity platform):
 * - OAuth 2.0 authorization code flow: `/{tenant}/oauth2/v2.0/authorize` and
 *   `/{tenant}/oauth2/v2.0/token`; `id_token` is returned when `openid` was
 *   requested.
 * - ID token claims reference: `aud` = app ID, `iss` ends in `/v2.0` and
 *   contains the tenant GUID, `tid`, `oid`, `nonce`, `nbf`/`exp`.
 * - OpenID configuration: issuer `https://login.microsoftonline.com/{tenantid}/v2.0`,
 *   keys at `https://login.microsoftonline.com/common/discovery/v2.0/keys`,
 *   signing algorithm RS256.
 */

const LOGIN_HOST = 'https://login.microsoftonline.com'

/** The `tid` Microsoft uses for personal Microsoft accounts. */
const CONSUMER_TENANT_ID = '9188040d-6c67-4c5b-b112-36a304b66dad'

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export const MICROSOFT_JWKS_URL = `${LOGIN_HOST}/common/discovery/v2.0/keys`

export function microsoftAuthorizationUrl(tenantId: string): string {
  return `${LOGIN_HOST}/${encodeURIComponent(tenantId)}/oauth2/v2.0/authorize`
}

export function microsoftTokenUrl(tenantId: string): string {
  return `${LOGIN_HOST}/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`
}

/**
 * The OpenID Connect `nonce` sent to Microsoft. It is derived from the
 * browser-bound state nonce, so the callback can recompute it without extra
 * state and the ID token is tied to the flow that started it.
 */
export function deriveOidcNonce(stateNonce: string): string {
  return createHash('sha256').update(`oidc-nonce:${stateNonce}`).digest('base64url')
}

export interface MicrosoftIdentity {
  /** The `email` claim, only when present. Never `preferred_username` or `upn`. */
  email?: string
  /**
   * Whether the address may be used to link to an existing account:
   * the token carries `xms_edov: true` (domain owner verified), or the user is
   * a member (not a guest) of the single tenant the app is pinned to by GUID.
   */
  emailVerified: boolean
  name?: string
  /** Stable identity key: `<tid>.<oid>`. Never the email address. */
  providerId: string
}

type KeySet = Parameters<typeof jwtVerify>[1]

let remoteKeys: KeySet | undefined

function defaultKeySet(): KeySet {
  remoteKeys ??= createRemoteJWKSet(new URL(MICROSOFT_JWKS_URL))
  return remoteKeys
}

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && timingSafeEqual(left, right)
}

function stringClaim(payload: JWTPayload, name: string): string | undefined {
  const value = payload[name]
  return typeof value === 'string' && value ? value : undefined
}

/**
 * Validates the ID token returned by the token endpoint and extracts the
 * identity.
 *
 * Checks: RS256 signature against Microsoft's JWKS, `iss` is the tenant-specific
 * v2.0 issuer for the token's own `tid`, `aud` equals the client ID, `exp` and
 * `nbf` (60 s tolerance), `nonce`, and `tid`: it must equal the configured tenant
 * GUID, or for a domain-configured tenant it must be a GUID that is not the
 * personal-account tenant.
 *
 * Throws on any failure; callers must treat that as a failed login.
 */
export async function verifyMicrosoftIdToken(args: {
  clientId: string
  expectedNonce: string
  idToken: string
  /** Test seam: key set used instead of Microsoft's remote JWKS. */
  keySet?: KeySet
  tenantId: string
}): Promise<MicrosoftIdentity> {
  const { clientId, expectedNonce, idToken, tenantId } = args

  // Peek at `tid` first: the issuer is tenant-specific, so it is only known
  // once the tenant is known. Nothing from the unverified payload is trusted
  // beyond choosing which issuer the verified token must have; the signature
  // check below fails for any other value.
  const tidClaim = unverifiedTid(idToken)

  if (!tidClaim || !GUID.test(tidClaim)) {
    throw new Error('ID token has no valid tid')
  }

  const configuredGuid = GUID.test(tenantId)

  if (configuredGuid && tidClaim.toLowerCase() !== tenantId.toLowerCase()) {
    throw new Error('ID token tenant does not match the configured tenant')
  }

  if (tidClaim.toLowerCase() === CONSUMER_TENANT_ID) {
    throw new Error('ID token is from the personal account tenant')
  }

  const { payload } = await jwtVerify(idToken, args.keySet ?? defaultKeySet(), {
    algorithms: ['RS256'],
    audience: clientId,
    clockTolerance: 60,
    issuer: `${LOGIN_HOST}/${tidClaim}/v2.0`,
    requiredClaims: ['exp', 'iss', 'aud'],
  })

  const nonce = stringClaim(payload, 'nonce')

  if (!nonce || !safeEqual(nonce, expectedNonce)) {
    throw new Error('ID token nonce mismatch')
  }

  const tid = stringClaim(payload, 'tid')
  const oid = stringClaim(payload, 'oid')

  if (!tid || tid.toLowerCase() !== tidClaim.toLowerCase() || !oid || !GUID.test(oid)) {
    throw new Error('ID token has no valid tid/oid')
  }

  const email = stringClaim(payload, 'email')

  // A guest signed in with an external identity has an `idp` that differs from
  // `iss`; its address is not controlled by the tenant.
  const idp = stringClaim(payload, 'idp')
  const isGuest = idp !== undefined && idp !== payload.iss
  const tenantMember = configuredGuid && !isGuest

  return {
    name: stringClaim(payload, 'name'),
    email,
    emailVerified: email !== undefined && (payload.xms_edov === true || tenantMember),
    providerId: `${tid.toLowerCase()}.${oid.toLowerCase()}`,
  }
}

function unverifiedTid(idToken: string): string | undefined {
  const segments = idToken.split('.')

  if (segments.length !== 3) {
    return undefined
  }

  try {
    const claims = JSON.parse(Buffer.from(segments[1], 'base64url').toString('utf8')) as unknown
    const tid = (claims as { tid?: unknown } | null)?.tid
    return typeof tid === 'string' ? tid : undefined
  } catch {
    return undefined
  }
}
