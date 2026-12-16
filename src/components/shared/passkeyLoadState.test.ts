import { describe, expect, it } from 'vitest'

import { classifyPasskeyLoadError, passkeyLoadMessage } from './passkeyLoadState.js'

describe('classifyPasskeyLoadError', () => {
  it('treats 403 as forbidden', () => {
    expect(classifyPasskeyLoadError({ status: 403 })).toBe('forbidden')
  })

  it.each([401, 404, 500, undefined])('treats status %s as a failure', (status) => {
    expect(classifyPasskeyLoadError({ status })).toBe('failed')
  })

  it('treats non-object errors (e.g. network failures) as a failure', () => {
    expect(classifyPasskeyLoadError(new TypeError('Failed to fetch'))).toBe('failed')
    expect(classifyPasskeyLoadError(null)).toBe('failed')
    expect(classifyPasskeyLoadError('boom')).toBe('failed')
  })
})

describe('passkeyLoadMessage', () => {
  it('returns nothing when loading succeeded', () => {
    expect(passkeyLoadMessage(null)).toBeNull()
  })

  it('maps forbidden to a neutral hint', () => {
    expect(passkeyLoadMessage('forbidden')).toEqual({
      key: 'passkey.loadForbidden',
      tone: 'neutral',
    })
  })

  it('maps other failures to the red error', () => {
    expect(passkeyLoadMessage('failed')).toEqual({ key: 'passkey.loadFailed', tone: 'error' })
  })
})
