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
 * - Optional claims reference: `xms_edov` (boolean, whether the email domain
 *   owner was verified; only returned when the `email` claim is present) and
 *   `acct` (0 member, 1 guest). `email` is mutable and not for authorization
 *   (ID token claims reference). `idp` "is identical to the value of the issuer
 *   claim unless the user account isn't in the same tenant as the issuer -
 *   guests, for instance. If the claim isn't present, it means that the value
 *   of `iss` can be used instead."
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

/**
 * Thrown when a B2B guest signs in while `allowGuests` is not enabled. Callers
 * map it to a dedicated failure code. The message carries no token data.
 */
export class MicrosoftGuestNotAllowedError extends Error {
  readonly detectedBy: 'acct' | 'idp'

  constructor(detectedBy: 'acct' | 'idp') {
    super(
      `ID token is from a B2B guest account (detected via ${detectedBy}); set allowGuests to accept`,
    )
    this.name = 'MicrosoftGuestNotAllowedError'
    this.detectedBy = detectedBy
  }
}

/**
 * How the guest check was decided: `acct` (optional claim), `idp` (the identity
 * provider claim compared with the issuer), or `undetermined` when the token
 * carried neither claim, so a guest could not be told apart from a member.
 */
export type MicrosoftGuestDetection = 'acct' | 'idp' | 'undetermined'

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
  /** Which claim the guest check relied on; see {@link MicrosoftGuestDetection}. */
  guestDetection: MicrosoftGuestDetection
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

const IDP_HOSTS = new Set(['login.microsoftonline.com', 'login.windows.net', 'sts.windows.net'])

/**
 * Whether the `idp` claim names the token's own tenant. Per the ID token claims
 * reference `idp` equals `iss` unless the account is not in the issuer's tenant
 * (guests). Equality with `iss` is the primary test; as the v2.0 issuer is
 * `https://login.microsoftonline.com/<tid>/v2.0` while an `idp` may be written
 * in the older `https://sts.windows.net/<tid>/` form, a Microsoft STS URL whose
 * first path segment is the token's `tid` is also the same tenant. Anything
 * else (`live.com`, another tenant, an unparseable value) is a different
 * identity provider: fail closed.
 */
function idpIsOwnTenant(idp: unknown, issuer: string, tid: string): boolean {
  if (typeof idp !== 'string' || !idp) {
    return false
  }

  if (idp === issuer) {
    return true
  }

  try {
    const url = new URL(idp)
    const first = url.pathname.split('/').filter(Boolean)[0]

    return (
      url.protocol === 'https:' &&
      IDP_HOSTS.has(url.hostname.toLowerCase()) &&
      first !== undefined &&
      first.toLowerCase() === tid.toLowerCase()
    )
  } catch {
    return false
  }
}

/**
 * Guest classification, fail closed. Sources: Microsoft Learn, optional claims
 * reference (`acct`: "If the user is a member of the tenant, the value is 0. If
 * they're a guest, the value is 1") and ID token claims reference (`idp`, see
 * {@link idpIsOwnTenant}).
 *
 * - `acct` present and not `0`: guest (a value other than 0 is never a member).
 * - `idp` present and not the token's own tenant: guest, also when `acct` is 0.
 * - Otherwise `acct` 0 (member) or `idp` equal to the issuer (member).
 * - Neither claim: undetermined. `acct` is optional and `idp` is not always
 *   emitted, so such a token is not provably a guest and is not rejected; the
 *   caller warns instead of claiming protection.
 */
function classifyGuest(
  payload: JWTPayload,
  tid: string,
): { detectedBy?: 'acct' | 'idp'; guest: boolean; method: MicrosoftGuestDetection } {
  const hasAcct = payload.acct !== undefined
  const hasIdp = payload.idp !== undefined
  const memberAcct = payload.acct === 0 || payload.acct === '0'

  if (hasAcct && !memberAcct) {
    return { detectedBy: 'acct', guest: true, method: 'acct' }
  }

  if (hasIdp && !idpIsOwnTenant(payload.idp, String(payload.iss), tid)) {
    return { detectedBy: 'idp', guest: true, method: hasAcct ? 'acct' : 'idp' }
  }

  if (hasAcct) {
    return { guest: false, method: 'acct' }
  }

  return { guest: false, method: hasIdp ? 'idp' : 'undetermined' }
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
 * B2B guests are rejected unless `allowGuests` is set: `acct` is `1` for a
 * guest (optional claim), and `idp` differs from the issuer's tenant for a
 * guest (see `classifyGuest`). A token with neither claim cannot be classified;
 * it is accepted and reported as `guestDetection: 'undetermined'`.
 *
 * Throws on any failure; callers must treat that as a failed login.
 */
export async function verifyMicrosoftIdToken(args: {
  /** Accept B2B guest accounts (`acct` claim `1`, or a foreign `idp`). Default: reject them. */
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

  const guest = classifyGuest(payload, tidClaim)

  if (guest.guest && !args.allowGuests) {
    throw new MicrosoftGuestNotAllowedError(guest.detectedBy ?? 'acct')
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
    guestDetection: guest.method,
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
