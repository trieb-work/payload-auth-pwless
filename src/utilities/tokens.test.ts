import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

import {
  hashToken,
  signChallengeToken,
  signMagicLinkToken,
  verifyChallengeToken,
  verifyMagicLinkToken,
} from './tokens'

const TEST_SECRET = 'test-secret-for-payload-auth-unit-tests-min-32-chars'

beforeAll(() => {
  vi.stubEnv('PAYLOAD_SECRET', TEST_SECRET)
})

afterAll(() => {
  vi.unstubAllEnvs()
})

describe('signMagicLinkToken / verifyMagicLinkToken', () => {
  it('should sign and verify a magic link token', async () => {
    const token = await signMagicLinkToken({
      applicationContext: 'backoffice',
      email: 'magic@example.com',
    })

    const verified = await verifyMagicLinkToken(token)
    expect(verified.email).toBe('magic@example.com')
    expect(verified.applicationContext).toBe('backoffice')
  })

  it('should sign a magic link token without applicationContext', async () => {
    const token = await signMagicLinkToken({ email: 'nocontext@example.com' })
    const verified = await verifyMagicLinkToken(token)
    expect(verified.email).toBe('nocontext@example.com')
    expect(verified.applicationContext).toBeUndefined()
  })

  it('should reject a challenge token used as magic link token', async () => {
    const challengeToken = await signChallengeToken('challenge-abc')
    await expect(verifyMagicLinkToken(challengeToken)).rejects.toThrow('Invalid token purpose')
  })
})

describe('signChallengeToken / verifyChallengeToken', () => {
  it('should sign and verify a challenge token with userId', async () => {
    const token = await signChallengeToken('challenge-abc', 'user-123')
    const verified = await verifyChallengeToken(token)
    expect(verified.challenge).toBe('challenge-abc')
    expect(verified.userId).toBe('user-123')
  })

  it('should sign and verify a challenge token without userId', async () => {
    const token = await signChallengeToken('challenge-def')
    const verified = await verifyChallengeToken(token)
    expect(verified.challenge).toBe('challenge-def')
    expect(verified.userId).toBeUndefined()
  })

  it('should reject a magic link token used as challenge token', async () => {
    const magicToken = await signMagicLinkToken({
      email: 'test@example.com',
    })
    await expect(verifyChallengeToken(magicToken)).rejects.toThrow('Invalid token purpose')
  })
})

describe('hashToken', () => {
  it('is a stable SHA-256 hex digest that does not contain the token', () => {
    const hashed = hashToken('a-magic-link-token')

    expect(hashed).toBe(hashToken('a-magic-link-token'))
    expect(hashed).toMatch(/^[0-9a-f]{64}$/)
    expect(hashed).not.toContain('a-magic-link-token')
    expect(hashToken('another-token')).not.toBe(hashed)
  })
})

describe('PAYLOAD_SECRET validation', () => {
  it('should throw if PAYLOAD_SECRET is not set', async () => {
    vi.stubEnv('PAYLOAD_SECRET', '')
    await expect(signMagicLinkToken({ email: 'test@example.com' })).rejects.toThrow(
      'PAYLOAD_SECRET environment variable is required',
    )
    vi.stubEnv('PAYLOAD_SECRET', TEST_SECRET)
  })
})
