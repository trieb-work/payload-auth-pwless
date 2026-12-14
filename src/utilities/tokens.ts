import { createHash, randomUUID } from 'crypto'
import { jwtVerify, SignJWT } from 'jose'

import { DEFAULT_MAGIC_LINK_VALIDITY } from '../types'

/**
 * Encodes the PAYLOAD_SECRET as a Uint8Array for use with jose.
 * Must match the secret Payload uses for HS256 JWT signing.
 */
function getSecret(): Uint8Array {
  const secret = process.env.PAYLOAD_SECRET
  if (!secret) {
    throw new Error('PAYLOAD_SECRET environment variable is required')
  }
  return new TextEncoder().encode(secret)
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

/**
 * Signs a short-lived JWT for magic link tokens.
 */
export async function signMagicLinkToken(
  claims: {
    applicationContext?: string
    email: string
  },
  validitySeconds: number = DEFAULT_MAGIC_LINK_VALIDITY,
): Promise<string> {
  return new SignJWT({
    applicationContext: claims.applicationContext,
    email: claims.email,
    purpose: 'magic-link',
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setJti(randomUUID())
    .setExpirationTime(`${validitySeconds}s`)
    .sign(getSecret())
}

/**
 * Verifies a magic link token and returns its claims.
 */
export async function verifyMagicLinkToken(
  token: string,
): Promise<{ applicationContext?: string; email: string; jti: string }> {
  const { payload } = await jwtVerify(token, getSecret())
  if (payload.purpose !== 'magic-link') {
    throw new Error('Invalid token purpose')
  }
  if (!payload.jti) {
    throw new Error('Magic link token missing jti')
  }
  return {
    applicationContext: payload.applicationContext as string | undefined,
    email: payload.email as string,
    jti: payload.jti,
  }
}

/**
 * Signs a short-lived JWT for WebAuthn challenge storage (5 minutes).
 * This avoids server-side session state for challenge verification.
 */
export async function signChallengeToken(challenge: string, userId?: string): Promise<string> {
  return new SignJWT({
    challenge,
    purpose: 'webauthn-challenge',
    userId,
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(getSecret())
}

/**
 * Verifies a WebAuthn challenge token and returns the challenge string.
 */
export async function verifyChallengeToken(
  token: string,
): Promise<{ challenge: string; userId?: string }> {
  const { payload } = await jwtVerify(token, getSecret())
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
  provider: string
  returnUrl: string
}

/**
 * Signs the OAuth `state` param as a short-lived JWT so it can't be
 * tampered with in transit (e.g. to redirect to an attacker-controlled URL).
 */
export async function signOAuthState(claims: OAuthStateClaims): Promise<string> {
  return new SignJWT({
    appContext: claims.appContext,
    provider: claims.provider,
    purpose: 'oauth-state',
    returnUrl: claims.returnUrl,
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('10m')
    .sign(getSecret())
}

/**
 * Verifies an OAuth `state` JWT and returns its claims.
 */
export async function verifyOAuthState(token: string): Promise<OAuthStateClaims> {
  const { payload } = await jwtVerify(token, getSecret())
  if (payload.purpose !== 'oauth-state') {
    throw new Error('Invalid token purpose')
  }
  return {
    appContext: payload.appContext as string | undefined,
    provider: payload.provider as string,
    returnUrl: payload.returnUrl as string,
  }
}
