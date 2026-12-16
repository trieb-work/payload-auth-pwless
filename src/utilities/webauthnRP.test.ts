import type { PayloadRequest } from 'payload'

import { beforeEach, describe, expect, it, vi } from 'vitest'

import type { ResolvedAuthPluginOptions } from '../types.js'

import { resolveOptions } from '../types.js'
import {
  findRpIDOriginMismatches,
  isHostWithinRpID,
  resetWebAuthnWarnings,
  resolveWebAuthnRP,
} from './webauthnRP.js'

function makeOptions(
  overrides: Parameters<typeof resolveOptions>[0] = {},
): ResolvedAuthPluginOptions {
  return resolveOptions({
    allowedOrigins: ['http://app.localhost:3006', 'http://backoffice.localhost:3006'],
    serverURL: 'http://localhost:3006',
    ...overrides,
  })
}

const logger = { debug: vi.fn(), error: vi.fn(), info: vi.fn(), warn: vi.fn() }

function makeReq(headers: Record<string, string>, url = 'http://localhost:3006/'): PayloadRequest {
  return {
    headers: new Headers(headers),
    payload: { logger },
    url,
  } as unknown as PayloadRequest
}

beforeEach(() => {
  resetWebAuthnWarnings()
  logger.warn.mockClear()
  logger.debug.mockClear()
})

describe('resolveWebAuthnRP — rpID configured', () => {
  const multiHost = makeOptions({
    allowedOrigins: ['https://example.com', 'https://www.example.com'],
    rpID: 'example.com',
    serverURL: 'https://www.example.com',
  })

  it('keeps the configured rpID and serves the www origin under it', () => {
    // The regression this fixes: the rpID used to be derived from the request
    // host, so `www.` produced `www.example.com` while every migrated passkey
    // was scoped to the apex — silently breaking all of them.
    const req = makeReq(
      { host: 'www.example.com', 'x-forwarded-proto': 'https' },
      'https://www.example.com/',
    )

    const { origin, rpID, usedFallbackRpID } = resolveWebAuthnRP(req, multiHost)

    expect(rpID).toBe('example.com')
    expect(origin).toBe('https://www.example.com')
    expect(usedFallbackRpID).toBe(false)
  })

  it('serves the apex origin as well (list of allowed origins)', () => {
    const req = makeReq(
      { host: 'example.com', 'x-forwarded-proto': 'https' },
      'https://example.com/login',
    )

    const { origin, rpID } = resolveWebAuthnRP(req, multiHost)

    expect(rpID).toBe('example.com')
    expect(origin).toBe('https://example.com')
  })

  it('never derives a different domain from a forged host header', () => {
    const req = makeReq({ host: 'evil.example.net' }, 'https://evil.example.net/')

    const { origin, rpID } = resolveWebAuthnRP(req, multiHost)

    expect(rpID).toBe('example.com')
    expect(origin).toBe('https://www.example.com')
    expect(logger.warn).toHaveBeenCalled()
  })

  it('accepts a subdomain host as rpID when the app configured one', () => {
    const options = makeOptions({ rpID: 'localhost' })
    const req = makeReq({ host: 'app.localhost:3006' })

    const { origin, rpID } = resolveWebAuthnRP(req, options)

    // `localhost` is a suffix of `app.localhost`, so the browser origin works.
    expect(rpID).toBe('localhost')
    expect(origin).toBe('http://app.localhost:3006')
  })
})

describe('resolveWebAuthnRP — warning cache', () => {
  it('logs a bounded number of lines for many distinct forged origins', () => {
    const multiHost = makeOptions({
      allowedOrigins: ['https://example.com', 'https://www.example.com'],
      rpID: 'example.com',
      serverURL: 'https://www.example.com',
    })

    for (let index = 0; index < 500; index++) {
      const host = `attacker-${index}.example.net`

      resolveWebAuthnRP(makeReq({ host }, `https://${host}/`), multiHost)
    }

    // Capped: one line per distinct origin up to 20, then silent.
    expect(logger.warn).toHaveBeenCalledTimes(20)
    // ...but every occurrence is still available at debug level.
    expect(logger.debug).toHaveBeenCalledTimes(500)
  })

  it('warns once per repeated origin and names the origin', () => {
    const multiHost = makeOptions({
      allowedOrigins: ['https://example.com'],
      rpID: 'example.com',
      serverURL: 'https://example.com',
    })

    for (let index = 0; index < 5; index++) {
      resolveWebAuthnRP(makeReq({ host: 'bot.example.net' }, 'https://bot.example.net/'), multiHost)
    }

    expect(logger.warn).toHaveBeenCalledTimes(1)
    expect(logger.warn.mock.calls[0][0]).toContain('https://bot.example.net')
  })

  it('still reports a real misconfiguration after a bot hit', () => {
    const multiHost = makeOptions({
      allowedOrigins: ['https://example.com'],
      rpID: 'example.com',
      serverURL: 'https://example.com',
    })

    resolveWebAuthnRP(makeReq({ host: 'bot.example.net' }, 'https://bot.example.net/'), multiHost)
    resolveWebAuthnRP(makeReq({ host: 'real.other.org' }, 'https://real.other.org/'), multiHost)

    expect(logger.warn).toHaveBeenCalledTimes(2)
    expect(logger.warn.mock.calls[1][0]).toContain('real.other.org')
  })

  it('truncates and sanitises long or control-character origins', () => {
    const multiHost = makeOptions({
      allowedOrigins: ['https://example.com'],
      rpID: 'example.com',
      serverURL: 'https://example.com',
    })
    const host = `${'a'.repeat(300)}\nINJECTED.example.net`
    // Real `Headers` reject control characters; stub `get` to exercise the guard.
    const req = {
      headers: { get: (name: string) => (name === 'x-forwarded-host' ? host : null) },
      payload: { logger },
      url: 'https://example.com/',
    } as unknown as PayloadRequest

    resolveWebAuthnRP(req, multiHost)

    const message = logger.warn.mock.calls[0][0] as string

    expect(message).not.toContain('\n')
    expect(message).not.toContain('INJECTED')
    expect(message.length).toBeLessThan(500)
  })
})

describe('resolveWebAuthnRP — no rpID configured', () => {
  it('falls back to the allowlisted request host (dev convenience)', () => {
    const req = makeReq({ host: 'app.localhost:3006' })

    const { origin, rpID, usedFallbackRpID } = resolveWebAuthnRP(req, makeOptions())

    expect(rpID).toBe('app.localhost')
    expect(origin).toBe('http://app.localhost:3006')
    expect(usedFallbackRpID).toBe(true)
  })

  it('respects x-forwarded-host / x-forwarded-proto from a reverse proxy', () => {
    const req = makeReq({
      host: 'localhost:3006',
      'x-forwarded-host': 'backoffice.localhost:3006',
      'x-forwarded-proto': 'http',
    })

    const { origin, rpID } = resolveWebAuthnRP(req, makeOptions())

    expect(rpID).toBe('backoffice.localhost')
    expect(origin).toBe('http://backoffice.localhost:3006')
  })

  it('warns in production instead of silently trusting the request host', () => {
    const previous = process.env.NODE_ENV
    // @ts-expect-error writable at runtime
    process.env.NODE_ENV = 'production'

    try {
      const req = makeReq(
        { host: 'app.example.com', 'x-forwarded-proto': 'https' },
        'https://app.example.com/',
      )

      const { rpID } = resolveWebAuthnRP(
        req,
        makeOptions({
          allowedOrigins: ['https://app.example.com'],
          serverURL: 'https://app.example.com',
        }),
      )

      expect(rpID).toBe('app.example.com')
      expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('rpID'))
      expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('"app.example.com"'))
    } finally {
      // @ts-expect-error restore the test environment
      process.env.NODE_ENV = previous
    }
  })

  it('uses serverURL when the request origin is not allowlisted (anti-spoofing)', () => {
    const req = makeReq({ host: 'evil.example.com' }, 'http://evil.example.com/')

    const { origin, rpID } = resolveWebAuthnRP(req, makeOptions())

    expect(origin).toBe('http://localhost:3006')
    expect(rpID).toBe('localhost')
  })

  it('produces an origin whose host belongs to the rpID', () => {
    const req = makeReq({ host: 'app.localhost:3006' })

    const { origin, rpID } = resolveWebAuthnRP(req, makeOptions())

    expect(isHostWithinRpID(new URL(origin).hostname, rpID)).toBe(true)
  })
})

describe('isHostWithinRpID', () => {
  it('matches the rpID itself and its subdomains only', () => {
    expect(isHostWithinRpID('example.com', 'example.com')).toBe(true)
    expect(isHostWithinRpID('www.example.com', 'example.com')).toBe(true)
    expect(isHostWithinRpID('app.www.example.com', 'example.com')).toBe(true)
    expect(isHostWithinRpID('example.com.evil.test', 'example.com')).toBe(false)
    expect(isHostWithinRpID('notexample.com', 'example.com')).toBe(false)
  })
})

describe('findRpIDOriginMismatches', () => {
  it('reports allowed origins that the rpID does not cover', () => {
    const problems = findRpIDOriginMismatches(
      makeOptions({
        allowedOrigins: ['https://example.com', 'https://other.example.org'],
        rpID: 'example.com',
        serverURL: 'https://example.com',
      }),
    )

    expect(problems).toHaveLength(1)
    expect(problems[0]).toContain('other.example.org')
  })

  it('accepts apex + www for an apex rpID', () => {
    expect(
      findRpIDOriginMismatches(
        makeOptions({
          allowedOrigins: ['https://example.com', 'https://www.example.com'],
          rpID: 'example.com',
          serverURL: 'https://example.com',
        }),
      ),
    ).toEqual([])
  })

  it('reports nothing when no rpID is configured', () => {
    expect(findRpIDOriginMismatches(makeOptions())).toEqual([])
  })
})
