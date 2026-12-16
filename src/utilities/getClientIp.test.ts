import type { PayloadRequest } from 'payload'

import { describe, expect, it } from 'vitest'

import { getClientIdentifier, getClientIp, UNKNOWN_CLIENT_IDENTIFIER } from './getClientIp.js'

function mockRequest(headers: Record<string, string> = {}): PayloadRequest {
  const headersObj = new Headers(headers)
  return { headers: headersObj } as unknown as PayloadRequest
}

describe('getClientIp', () => {
  it('should extract IP from x-forwarded-for header', () => {
    const req = mockRequest({ 'x-forwarded-for': '203.0.113.50' })
    expect(getClientIp(req)).toBe('203.0.113.50')
  })

  it('uses the right-most x-forwarded-for entry by default', () => {
    // The right-most entry is the one the closest proxy appended; the entries
    // in front of it are client-claimed and must not select the rate limit
    // bucket.
    const req = mockRequest({ 'x-forwarded-for': '203.0.113.50, 70.41.3.18, 150.172.238.178' })
    expect(getClientIp(req)).toBe('150.172.238.178')
  })

  it('can be told to trust the client-claimed first entry', () => {
    const req = mockRequest({ 'x-forwarded-for': '203.0.113.50, 150.172.238.178' })
    expect(getClientIp(req, { forwardedForIndex: 'first' })).toBe('203.0.113.50')
  })

  it('trusts no header at all when the header list is empty', () => {
    const req = mockRequest({ 'x-forwarded-for': '203.0.113.50', 'x-real-ip': '203.0.113.51' })
    expect(getClientIp(req, { headers: [] })).toBeUndefined()
  })

  it('ignores header values that are not IP addresses', () => {
    const req = mockRequest({ 'x-forwarded-for': 'not-an-ip' })
    expect(getClientIp(req)).toBeUndefined()
  })

  it('should trim whitespace from IP', () => {
    const req = mockRequest({ 'x-forwarded-for': '  10.0.0.1  ' })
    expect(getClientIp(req)).toBe('10.0.0.1')
  })

  it('should return undefined when no x-forwarded-for header', () => {
    const req = mockRequest({})
    expect(getClientIp(req)).toBeUndefined()
  })

  it('should return undefined for empty x-forwarded-for header', () => {
    const req = mockRequest({ 'x-forwarded-for': '' })
    expect(getClientIp(req)).toBeUndefined()
  })

  it('should handle IPv6 addresses', () => {
    const req = mockRequest({ 'x-forwarded-for': '2001:db8::1' })
    expect(getClientIp(req)).toBe('2001:db8::1')
  })
})

describe('getClientIp normalisation', () => {
  it('strips an IPv4 port so it is not part of the rate limit key', () => {
    expect(getClientIp(mockRequest({ 'x-forwarded-for': '203.0.113.7:4711' }))).toBe('203.0.113.7')
    expect(getClientIdentifier(mockRequest({ 'x-forwarded-for': '203.0.113.7:1' }))).toBe(
      getClientIdentifier(mockRequest({ 'x-forwarded-for': '203.0.113.7:2' })),
    )
  })

  it('matches configured header names case-insensitively', () => {
    const req = mockRequest({ 'x-forwarded-for': '203.0.113.1, 203.0.113.2' })

    expect(getClientIp(req, { headers: ['X-Forwarded-For'] })).toBe('203.0.113.2')
  })
})

describe('getClientIdentifier', () => {
  it('keys the bucket on the resolved IP address', () => {
    expect(getClientIdentifier(mockRequest({ 'x-forwarded-for': '203.0.113.7' }))).toBe(
      'ip:203.0.113.7',
    )
  })

  it('uses one constant bucket when no trusted header resolves, whatever the User-Agent says', () => {
    const first = getClientIdentifier(mockRequest({ 'user-agent': 'agent-a' }), { headers: [] })
    const second = getClientIdentifier(mockRequest({ 'user-agent': 'agent-b' }), { headers: [] })
    const none = getClientIdentifier(mockRequest({}), { headers: [] })

    expect(first).toBe(UNKNOWN_CLIENT_IDENTIFIER)
    expect(second).toBe(first)
    expect(none).toBe(first)
  })

  it('does not let a rotating User-Agent or an untrusted header pick a bucket', () => {
    const identifiers = new Set(
      Array.from({ length: 20 }, (_, index) =>
        getClientIdentifier(
          mockRequest({ 'user-agent': `agent-${index}`, 'x-real-ip': `203.0.113.${index}` }),
          { headers: ['x-forwarded-for'] },
        ),
      ),
    )

    expect(identifiers).toEqual(new Set([UNKNOWN_CLIENT_IDENTIFIER]))
  })

  it('falls back to the shared bucket for a forged, non-IP header value', () => {
    expect(getClientIdentifier(mockRequest({ 'x-forwarded-for': 'not-an-ip' }))).toBe(
      UNKNOWN_CLIENT_IDENTIFIER,
    )
  })
})
