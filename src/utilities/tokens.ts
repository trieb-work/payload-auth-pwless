import { createHash } from 'crypto'
import { type JWTPayload, jwtVerify, SignJWT } from 'jose'

/**
 * Purpose-bound signing keys.
 *
 * Magic link tokens and OAuth `state` values are signed with a key derived from
 * `PAYLOAD_SECRET` plus a purpose label. This means a magic link token can never
 * be mistaken for a Payload auth token (Payload's own strategy signs and
 * verifies with `sha256(config.secret).hex.slice(0, 32)`), and the two token
 * types cannot be swapped for each other even if their claims were to collide.
 */
function getPurposeKey(purpose: string): Uint8Array {
  const secret = process.env.PAYLOAD_SECRET

  if (!secret) {
    throw new Error('PAYLOAD_SECRET environment variable is required')
  }

  return createHash('sha256').update(`${secret}:${purpose}`).digest()
}

/**
 * SHA-256 hash of a token, hex encoded.
 *
 * Magic link tokens are stored hashed: a database read (backup, log, replica)
 * must not hand out a working login link.
 */
export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex')
}

export interface MagicLinkTokenClaims extends JWTPayload {
  applicationContext?: string
  email: string
  jti: string
}

/**
 * Signs a short-lived, single-use magic link token.
 */
export async function signMagicLinkToken(
  claims: {
    applicationContext?: string
    email: string
  },
  validitySeconds: number,
): Promise<string> {
  const jti = createHash('sha256')
    .update(`${claims.email}:${Date.now()}:${Math.random()}`)
    .digest('hex')
    .slice(0, 32)

  return new SignJWT({
    applicationContext: claims.applicationContext,
    email: claims.email,
    purpose: 'magic-link',
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setJti(jti)
    .setExpirationTime(`${validitySeconds}s`)
    .sign(getPurposeKey('magic-link'))
}

/**
 * Verifies a magic link token and returns its claims.
 * Throws when the token is expired, tampered with or of the wrong type.
 */
export async function verifyMagicLinkToken(token: string): Promise<MagicLinkTokenClaims> {
  const { payload } = await jwtVerify(token, getPurposeKey('magic-link'))

  if (payload.purpose !== 'magic-link') {
    throw new Error('Invalid token purpose')
  }

  if (typeof payload.jti !== 'string' || !payload.jti) {
    throw new Error('Magic link token missing jti')
  }

  if (typeof payload.email !== 'string' || !payload.email) {
    throw new Error('Magic link token missing email')
  }

  return payload as MagicLinkTokenClaims
}

/**
 * Claims carried through the OAuth `state` round-trip.
 */
export interface OAuthStateClaims {
  appContext?: string
  codeVerifier?: string
  provider: string
  returnUrl: string
}

/**
 * Signs the OAuth `state` param (and, for providers that support it, the PKCE
 * `code_verifier`) as a short-lived JWT so neither can be tampered with in
 * transit — e.g. to redirect to an attacker-controlled URL.
 */
export async function signOAuthState(claims: OAuthStateClaims): Promise<string> {
  return new SignJWT({
    appContext: claims.appContext,
    codeVerifier: claims.codeVerifier,
    provider: claims.provider,
    purpose: 'oauth-state',
    returnUrl: claims.returnUrl,
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('10m')
    .sign(getPurposeKey('oauth-state'))
}

/**
 * Verifies an OAuth `state` JWT and returns its claims.
 */
export async function verifyOAuthState(token: string): Promise<OAuthStateClaims> {
  const { payload } = await jwtVerify(token, getPurposeKey('oauth-state'))

  if (payload.purpose !== 'oauth-state') {
    throw new Error('Invalid token purpose')
  }

  return {
    appContext: payload.appContext as string | undefined,
    codeVerifier: payload.codeVerifier as string | undefined,
    provider: payload.provider as string,
    returnUrl: payload.returnUrl as string,
  }
}
