import { describe, expect, it } from 'vitest'

import { createMockPayload, makeRequest } from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import { buildMagicLinkUrl, isSafeRedirectPath, resolveTrustedOrigin } from './requestOrigin.js'

const { payload } = createMockPayload()

const options = resolveOptions({
  allowedOrigins: ['https://www.example.com'],
  serverURL: 'https://example.com',
})

function request(host: string) {
  return makeRequest({
    headers: { host, 'x-forwarded-for': '10.0.0.1', 'x-forwarded-proto': 'https' },
    payload,
    url: `https://${host}/api/auth/magic-link/request`,
  })
}

describe('isSafeRedirectPath', () => {
  it('accepts same-origin, path-relative redirects', () => {
    expect(isSafeRedirectPath('/admin')).toBe(true)
    expect(isSafeRedirectPath('/admin/collections/posts')).toBe(true)
    expect(isSafeRedirectPath('/')).toBe(true)
  })

  it('rejects protocol-relative, absolute and backslash paths', () => {
    expect(isSafeRedirectPath('//evil.com')).toBe(false)
    expect(isSafeRedirectPath('https://evil.com')).toBe(false)
    expect(isSafeRedirectPath('/\\evil.com')).toBe(false)
    expect(isSafeRedirectPath('relative')).toBe(false)
  })

  it('rejects control characters that a browser would strip', () => {
    // `/\t/evil.com` is parsed as `//evil.com` after the tab is stripped.
    expect(isSafeRedirectPath('/\t/evil.com')).toBe(false)
    expect(isSafeRedirectPath('/x\nevil')).toBe(false)
    expect(isSafeRedirectPath('/x\r\nLocation: https://evil.test')).toBe(false)
    expect(isSafeRedirectPath('/\u0000')).toBe(false)
  })
})

describe('resolveTrustedOrigin', () => {
  it('uses an allowlisted request origin', () => {
    expect(resolveTrustedOrigin(request('www.example.com'), options)).toBe(
      'https://www.example.com',
    )
  })

  it('falls back to serverURL for a request origin that is not allowlisted', () => {
    // A forged Host header must never end up in an emailed link.
    expect(resolveTrustedOrigin(request('evil.test'), options)).toBe('https://example.com')
  })
})

describe('buildMagicLinkUrl', () => {
  it('is built from the allowlisted origin and the configured login path', () => {
    const url = buildMagicLinkUrl({
      context: 'app',
      options: resolveOptions({
        allowedOrigins: ['https://www.example.com'],
        contexts: { app: { loginPath: '/login' } },
        defaultContext: 'app',
        magicLink: { getLoginPath: ({ context }) => (context === 'app' ? '/sign-in' : '/login') },
        serverURL: 'https://example.com',
      }),
      req: request('www.example.com'),
      token: 'token-value',
    })

    expect(url).toBe('https://www.example.com/sign-in?token=token-value')
  })

  it('falls back to serverURL when the host is not allowlisted', () => {
    const url = buildMagicLinkUrl({
      options,
      req: request('evil.test'),
      token: 'token-value',
    })

    expect(url).toBe('https://example.com/login?token=token-value')
  })
})
