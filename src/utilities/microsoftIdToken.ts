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
 *   keys at `https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys`,
 *   signing algorithm RS256. The tenant-specific keys endpoint is used so that
 *   only keys published for the configured tenant are accepted. Apps with a
 *   custom signing key (claims-mapping policy) are not supported.
 * - Optional claims reference: `xms_edov` (email domain owner verified) and
 *   `acct` (0 member, 1 guest). `email` is mutable and not for authorization
 *   (ID token claims reference); `idp` differs from `iss` for guests.
 *   https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference
 *   https://learn.microsoft.com/entra/identity-platform/optional-claims-reference
 */

const LOGIN_HOST = 'https://login.microsoftonline.com'

/** The `tid` Microsoft uses for personal Microsoft accounts. */
const CONSUMER_TENANT_ID = '9188040d-6c67-4c5b-b112-36a304b66dad'

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function microsoftJwksUrl(tenantId: string): string {
  return `${LOGIN_HOST}/${encodeURIComponent(tenantId)}/discovery/v2.0/keys`
}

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
  /**
   * Which relevant claims the token carried (names only, never values), for
   * diagnostics of `email_missing` / `email_unverified` logins.
   */
  claimPresence: MicrosoftClaimPresence
  /** The `email` claim, only when present. Never `preferred_username` or `upn`. */
  email?: string
  /**
   * Whether the address may be used to link to an existing account or to
   * create one: only when the token carries `xms_edov: true` (the tenant
   * verified that the address's domain belongs to it). Microsoft documents the
   * `email` claim as mutable and not suitable for authorization, so tenant
   * membership alone is never enough.
   */
  emailVerified: boolean
  name?: string
  /** Stable identity key: `<tid>.<oid>`. Never the email address. */
  providerId: string
}

export interface MicrosoftClaimPresence {
  hasAcct: boolean
  hasEmail: boolean
  hasIdp: boolean
  hasXmsEdov: boolean
}

type KeySet = Parameters<typeof jwtVerify>[1]

const remoteKeys = new Map<string, KeySet>()

function defaultKeySet(tenantId: string): KeySet {
  let keys = remoteKeys.get(tenantId)

  if (!keys) {
    keys = createRemoteJWKSet(new URL(microsoftJwksUrl(tenantId)))
    remoteKeys.set(tenantId, keys)
  }

  return keys
}

/**
 * jose validation errors carry the decoded token payload (email, name, oid ...)
 * as own properties. Reduce them to their code and failing claim so that the
 * caller's logger never writes that PII.
 */
function sanitizeVerifyError(error: unknown): Error {
  const { claim, code } = (error ?? {}) as { claim?: unknown; code?: unknown }
  const parts = [typeof code === 'string' ? code : 'unknown']

  if (typeof claim === 'string') {
    parts.push(claim)
  }

  return new Error(`ID token rejected: ${parts.join(' ')}`)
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
 * B2B guests: the optional claim `acct` is `0` for a member of the tenant and
 * `1` for a guest (optional-claims-reference, "acct"). Guests are rejected
 * unless `allowGuests` is set. The claim is optional and must be added to the
 * ID token in the app registration; without it a guest cannot be told apart.
 *
 * Throws on any failure; callers must treat that as a failed login.
 */
export async function verifyMicrosoftIdToken(args: {
  /** Accept B2B guest accounts (`acct` claim `1`). Default: reject them. */
  allowGuests?: boolean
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

  let payload: JWTPayload

  try {
    ;({ payload } = await jwtVerify(idToken, args.keySet ?? defaultKeySet(tenantId), {
      algorithms: ['RS256'],
      audience: clientId,
      clockTolerance: 60,
      issuer: `${LOGIN_HOST}/${tidClaim}/v2.0`,
      requiredClaims: ['exp', 'iss', 'aud'],
    }))
  } catch (error) {
    throw sanitizeVerifyError(error)
  }

  const nonce = stringClaim(payload, 'nonce')

  if (!nonce || !safeEqual(nonce, expectedNonce)) {
    throw new Error('ID token nonce mismatch')
  }

  const tid = stringClaim(payload, 'tid')
  const oid = stringClaim(payload, 'oid')

  if (!tid || tid.toLowerCase() !== tidClaim.toLowerCase() || !oid || !GUID.test(oid)) {
    throw new Error('ID token has no valid tid/oid')
  }

  // `acct`: 0 = member of the tenant, 1 = guest. Microsoft Learn, "Optional
  // claims reference": https://learn.microsoft.com/entra/identity-platform/optional-claims-reference
  // Tolerate a string "1" defensively.
  if (!args.allowGuests && (payload.acct === 1 || payload.acct === '1')) {
    throw new Error('ID token is from a B2B guest account (acct=1); set allowGuests to accept')
  }

  const email = stringClaim(payload, 'email')

  return {
    name: stringClaim(payload, 'name'),
    claimPresence: {
      hasAcct: payload.acct !== undefined,
      hasEmail: email !== undefined,
      hasIdp: payload.idp !== undefined,
      hasXmsEdov: payload.xms_edov !== undefined,
    },
    email,
    emailVerified: email !== undefined && payload.xms_edov === true,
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
