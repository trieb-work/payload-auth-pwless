import { describe, expect, it } from 'vitest'

import { createMockPayload } from '../../tests/helpers/mockPayload.js'
import { createChallenge } from './webauthnChallenges.js'

describe('createChallenge', () => {
  it('writes to the challenge collection, which denies request-level access', async () => {
    const { payload, store } = createMockPayload({ lockedCollections: ['webauthn-challenges'] })

    const record = await createChallenge({
      type: 'authentication',
      challenge: 'abc',
      collection: 'webauthn-challenges',
      payload: payload as never,
      ttlSeconds: 60,
    })

    expect(record.challenge).toBe('abc')
    expect(store['webauthn-challenges']).toHaveLength(1)
  })
})
