import { createHash, randomBytes } from 'crypto'
import { type JWTPayload, jwtVerify, SignJWT } from 'jose'

/**
 * Purpose-bound signing keys.
 *
 * Magic link tokens and OAuth `state` values are signed with a key derived from
 * the app secret plus a purpose label. This means a magic link token can never
 * be mistaken for a Payload auth token (Payload's own strategy signs and
 * verifies with `sha256(config.secret).hex.slice(0, 32)`), and the two token
 * types cannot be swapped for each other even if their claims were to collide.
 *
 * The secret should always be `payload.secret` (Payload's own derived key) so
 * the plugin works no matter how the app supplies its secret — `PAYLOAD_SECRET`
 * in the environment or a `secret` in the config. The environment variable is
 * only a fallback for callers that have no Payload instance at hand.
 */
function getPurposeKey(purpose: string, secret?: string): Uint8Array {
  const base = secret || process.env.PAYLOAD_SECRET

  if (!base) {
    throw new Error(
      'PAYLOAD_SECRET environment variable is required (or pass payload.secret explicitly)',
    )
  }

  return createHash('sha256').update(`${base}:${purpose}`).digest()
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
 *
 * The JWT's `exp` equals the link's validity, and the `expiresAt` of the hashed
 * database record is checked atomically on every verification as well. Neither
 * is ever extended after the fact: a link is valid until the moment it was
 * issued for, never longer.
 */
export async function signMagicLinkToken(
  claims: {
    applicationContext?: string
    email: string
  },
  options: { secret?: string; validitySeconds?: number } = {},
): Promise<string> {
  const { secret, validitySeconds = 900 } = options

  const jti = randomBytes(16).toString('hex')

  return new SignJWT({
    applicationContext: claims.applicationContext,
    email: claims.email,
    purpose: 'magic-link',
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setJti(jti)
    .setExpirationTime(`${validitySeconds}s`)
    .sign(getPurposeKey('magic-link', secret))
}

/**
 * Verifies a magic link token and returns its claims.
 * Throws when the token is expired, tampered with or of the wrong type.
 */
export async function verifyMagicLinkToken(
  token: string,
  secret?: string,
): Promise<MagicLinkTokenClaims> {
  const { payload } = await jwtVerify(token, getPurposeKey('magic-link', secret))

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
 * Signs a short-lived JWT for WebAuthn challenge storage (5 minutes).
 *
 * Kept for the 0.2.0 passkey flow until it moves to server-side challenges in
 * the passkey layer of this stack.
 */
export async function signChallengeToken(
  challenge: string,
  userId?: string,
  secret?: string,
): Promise<string> {
  return new SignJWT({
    challenge,
    purpose: 'webauthn-challenge',
    userId,
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(getPurposeKey('webauthn-challenge', secret))
}

/**
 * Verifies a WebAuthn challenge token and returns the challenge string.
 */
export async function verifyChallengeToken(
  token: string,
  secret?: string,
): Promise<{ challenge: string; userId?: string }> {
  const { payload } = await jwtVerify(token, getPurposeKey('webauthn-challenge', secret))
  if (payload.purpose !== 'webauthn-challenge') {
    throw new Error('Invalid token purpose')
  }
  return {
    challenge: payload.challenge as string,
    userId: payload.userId as string | undefined,
  }
}

/**
 * Claims carried through the OAuth `state` round-trip.
 */
export interface OAuthStateClaims {
  appContext?: string
  codeVerifier?: string
  nonce?: string
  provider: string
  returnUrl: string
}

/**
 * Signs the OAuth `state` param (the PKCE `code_verifier` and the browser nonce
 * travel inside it) as a short-lived JWT so none of it can be tampered with in
 * transit — e.g. to redirect to an attacker-controlled URL.
 */
export async function signOAuthState(claims: OAuthStateClaims, secret?: string): Promise<string> {
  return new SignJWT({
    appContext: claims.appContext,
    codeVerifier: claims.codeVerifier,
    nonce: claims.nonce,
    provider: claims.provider,
    purpose: 'oauth-state',
    returnUrl: claims.returnUrl,
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('10m')
    .sign(getPurposeKey('oauth-state', secret))
}

/**
 * Verifies an OAuth `state` JWT and returns its claims.
 */
export async function verifyOAuthState(token: string, secret?: string): Promise<OAuthStateClaims> {
  const { payload } = await jwtVerify(token, getPurposeKey('oauth-state', secret))

  if (payload.purpose !== 'oauth-state') {
    throw new Error('Invalid token purpose')
  }

  return {
    appContext: payload.appContext as string | undefined,
    codeVerifier: payload.codeVerifier as string | undefined,
    nonce: payload.nonce as string | undefined,
    provider: payload.provider as string,
    returnUrl: payload.returnUrl as string,
  }
}

/**
 * Generates the random nonce that binds an OAuth `state` to the browser that
 * started the flow (login-CSRF protection).
 */
export function generateOAuthNonce(): string {
  return randomBytes(16).toString('hex')
}
