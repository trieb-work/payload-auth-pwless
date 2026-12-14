import type { PayloadRequest } from 'payload'

import { describe, expect, it } from 'vitest'

import { findSpoofableClientIpHeaders, getClientIp } from './getClientIp'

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

describe('findSpoofableClientIpHeaders', () => {
  it('reports every header nothing in this environment is known to overwrite', () => {
    expect(findSpoofableClientIpHeaders(['x-forwarded-for'], {})).toEqual(['x-forwarded-for'])
    expect(
      findSpoofableClientIpHeaders(['cf-connecting-ip', 'x-real-ip', 'x-forwarded-for'], {}),
    ).toEqual(['cf-connecting-ip', 'x-real-ip', 'x-forwarded-for'])
  })

  it('reports the Vercel header too, unless the runtime actually is Vercel', () => {
    // A client can send `x-vercel-forwarded-for` to any host that is not Vercel.
    expect(findSpoofableClientIpHeaders(['x-vercel-forwarded-for'], {})).toEqual([
      'x-vercel-forwarded-for',
    ])
    expect(findSpoofableClientIpHeaders(['x-vercel-forwarded-for'], { VERCEL: '1' })).toEqual([])
  })

  it('stays quiet when no header is trusted at all', () => {
    expect(findSpoofableClientIpHeaders([], {})).toEqual([])
    expect(findSpoofableClientIpHeaders([], { VERCEL: '1' })).toEqual([])
  })

  it('normalises casing and ignores blank entries', () => {
    expect(findSpoofableClientIpHeaders(['  X-Forwarded-For ', ''], {})).toEqual([
      'x-forwarded-for',
    ])
  })
})
