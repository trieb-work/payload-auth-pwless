import { jwtVerify } from 'jose'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

import {
  hashToken,
  signChallengeToken,
  signMagicLinkToken,
  signOAuthState,
  verifyChallengeToken,
  verifyMagicLinkToken,
  verifyOAuthState,
} from './tokens'

const RAW_SECRET = 'test-secret-for-payload-auth-unit-tests-min-32-chars'

beforeAll(() => {
  vi.stubEnv('PAYLOAD_SECRET', RAW_SECRET)
})

afterAll(() => {
  vi.unstubAllEnvs()
})

describe('hashToken', () => {
  it('is a stable SHA-256 hex digest and hides the token', () => {
    const token = 'super-secret-token'

    expect(hashToken(token)).toHaveLength(64)
    expect(hashToken(token)).toMatch(/^[0-9a-f]{64}$/)
    expect(hashToken(token)).toBe(hashToken(token))
    expect(hashToken(token)).not.toContain(token)
  })

  it('differs for different tokens', () => {
    expect(hashToken('a')).not.toBe(hashToken('b'))
  })
})

describe('magic link tokens', () => {
  it('carries email, context, jti and an expiry', async () => {
    const token = await signMagicLinkToken(
      { applicationContext: 'backoffice', email: 'alex@example.com' },
      { validitySeconds: 900 },
    )

    const claims = await verifyMagicLinkToken(token)

    expect(claims.email).toBe('alex@example.com')
    expect(claims.applicationContext).toBe('backoffice')
    expect(claims.jti).toHaveLength(32)
    expect(claims.exp! - claims.iat!).toBe(900)
  })

  it('issues a unique jti per token', async () => {
    const first = await verifyMagicLinkToken(
      await signMagicLinkToken({ email: 'a@example.com' }, { validitySeconds: 900 }),
    )
    const second = await verifyMagicLinkToken(
      await signMagicLinkToken({ email: 'a@example.com' }, { validitySeconds: 900 }),
    )

    expect(first.jti).not.toBe(second.jti)
  })

  it('rejects an expired token', async () => {
    vi.useFakeTimers()

    try {
      vi.setSystemTime(new Date('2026-01-01T00:00:00Z'))
      const token = await signMagicLinkToken({ email: 'a@example.com' }, { validitySeconds: 60 })

      vi.setSystemTime(new Date('2026-01-01T00:05:00Z'))

      await expect(verifyMagicLinkToken(token)).rejects.toThrow()
    } finally {
      vi.useRealTimers()
    }
  })

  it('is signed with a purpose-bound key, not with the raw app secret', async () => {
    const token = await signMagicLinkToken({ email: 'a@example.com' }, { validitySeconds: 900 })

    await expect(jwtVerify(token, new TextEncoder().encode(RAW_SECRET))).rejects.toThrow()
  })

  it('rejects a token that was tampered with', async () => {
    const token = await signMagicLinkToken({ email: 'a@example.com' }, { validitySeconds: 900 })
    const [header, , signature] = token.split('.')
    const forgedPayload = Buffer.from(
      JSON.stringify({ email: 'attacker@example.com', purpose: 'magic-link' }),
    ).toString('base64url')

    await expect(verifyMagicLinkToken(`${header}.${forgedPayload}.${signature}`)).rejects.toThrow()
  })

  it('rejects an OAuth state token presented as a magic link token', async () => {
    const state = await signOAuthState({
      provider: 'google',
      returnUrl: '/admin',
    })

    await expect(verifyMagicLinkToken(state)).rejects.toThrow()
  })

  it('requires PAYLOAD_SECRET to be configured', async () => {
    vi.stubEnv('PAYLOAD_SECRET', '')

    try {
      await expect(
        signMagicLinkToken({ email: 'a@example.com' }, { validitySeconds: 900 }),
      ).rejects.toThrow('PAYLOAD_SECRET environment variable is required')
    } finally {
      vi.stubEnv('PAYLOAD_SECRET', RAW_SECRET)
    }
  })
})

describe('OAuth state tokens', () => {
  it('round-trips the provider, return URL, context and PKCE verifier', async () => {
    const state = await signOAuthState({
      appContext: 'app',
      codeVerifier: 'verifier-123',
      provider: 'google',
      returnUrl: '/admin/collections/posts',
    })

    const claims = await verifyOAuthState(state)

    expect(claims.provider).toBe('google')
    expect(claims.returnUrl).toBe('/admin/collections/posts')
    expect(claims.appContext).toBe('app')
    expect(claims.codeVerifier).toBe('verifier-123')
  })

  it('rejects a magic link token presented as OAuth state', async () => {
    const token = await signMagicLinkToken({ email: 'a@example.com' }, { validitySeconds: 900 })

    await expect(verifyOAuthState(token)).rejects.toThrow()
  })

  it('rejects a state token signed for another purpose', async () => {
    const state = await signOAuthState({ provider: 'google', returnUrl: '/admin' })

    await expect(jwtVerify(state, new TextEncoder().encode(RAW_SECRET))).rejects.toThrow()
  })
})

describe('challenge tokens (0.2.0 passkey flow, until the passkey layer)', () => {
  it('round-trips a challenge with and without a user id', async () => {
    const withUser = await verifyChallengeToken(await signChallengeToken('challenge-abc', 'user-1'))
    const without = await verifyChallengeToken(await signChallengeToken('challenge-def'))

    expect(withUser).toEqual({ challenge: 'challenge-abc', userId: 'user-1' })
    expect(without.challenge).toBe('challenge-def')
    expect(without.userId).toBeUndefined()
  })

  it('is not interchangeable with a magic link token', async () => {
    const magic = await signMagicLinkToken({ email: 'alex@example.com' })

    await expect(verifyChallengeToken(magic)).rejects.toThrow()
    await expect(verifyMagicLinkToken(await signChallengeToken('challenge-abc'))).rejects.toThrow()
  })
})
