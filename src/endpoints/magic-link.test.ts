import type { PayloadRequest } from 'payload'

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

import { createMockPayload, makeRequest } from '../../tests/helpers/mockPayload'
import { resolveOptions } from '../types'
import { createMagicLinkEndpoints } from './magic-link'

beforeAll(() => {
  vi.stubEnv('PAYLOAD_SECRET', 'test-secret-for-payload-auth-unit-tests-min-32-chars')
})

afterAll(() => {
  vi.unstubAllEnvs()
})

const mockOptions = resolveOptions({ serverURL: 'http://localhost:3006' })

// Each test uses its own unique client IP so the module-level in-memory rate
// limiter in ../utilities/rateLimit does not leak state across test cases.
let ipCounter = 0
function uniqueIp(): string {
  ipCounter += 1
  return `10.0.0.${ipCounter}`
}

function makeReq(
  body: unknown,
  overrides: { headers?: Record<string, string>; payload?: Record<string, unknown> } = {},
): PayloadRequest {
  return {
    headers: new Headers({ 'x-forwarded-for': uniqueIp(), ...overrides.headers }),
    json: async () => body,
    payload: {
      create: vi.fn(),
      find: vi.fn().mockResolvedValue({ docs: [] }),
      logger: { error: vi.fn(), info: vi.fn(), warn: vi.fn() },
      sendEmail: vi.fn().mockResolvedValue(undefined),
      ...overrides.payload,
    },
  } as unknown as PayloadRequest
}

describe('createMagicLinkEndpoints', () => {
  it('should return /auth/magic-link/request and /auth/magic-link/verify', () => {
    const endpoints = createMagicLinkEndpoints(mockOptions)
    expect(endpoints.map((e) => e.path)).toEqual([
      '/auth/magic-link/request',
      '/auth/magic-link/verify',
    ])
    expect(endpoints.every((e) => e.method === 'post')).toBe(true)
  })

  describe('/auth/magic-link/request', () => {
    it('should return success:true and send an email for a known user', async () => {
      const endpoints = createMagicLinkEndpoints(mockOptions)
      const handler = endpoints[0].handler

      const existingUser = { id: 'user-1', email: 'user@example.com' }
      const mockSendEmail = vi.fn().mockResolvedValue(undefined)
      const req = makeReq(
        { email: 'user@example.com' },
        {
          payload: {
            find: vi.fn().mockResolvedValue({ docs: [existingUser] }),
            sendEmail: mockSendEmail,
          },
        },
      )

      const response = await handler(req)
      expect(response.status).toBe(200)
      const body = await response.json()
      expect(body.success).toBe(true)
    })

    it('anti-enumeration: returns success:true even for an unknown user when autoCreateUsers is disabled', async () => {
      const options = resolveOptions({
        magicLink: { autoCreateUsers: false },
        serverURL: 'http://localhost:3006',
      })
      const endpoints = createMagicLinkEndpoints(options)
      const handler = endpoints[0].handler

      const mockCreate = vi.fn()
      const req = makeReq(
        { email: 'unknown@example.com' },
        {
          payload: {
            create: mockCreate,
            find: vi.fn().mockResolvedValue({ docs: [] }),
          },
        },
      )

      const response = await handler(req)
      expect(response.status).toBe(200)
      const body = await response.json()
      expect(body.success).toBe(true)
      expect(mockCreate).not.toHaveBeenCalled()
    })

    it('anti-enumeration: returns success:true even when the request handler throws internally', async () => {
      const endpoints = createMagicLinkEndpoints(mockOptions)
      const handler = endpoints[0].handler

      const req = makeReq(
        { email: 'user@example.com' },
        {
          payload: {
            find: vi.fn().mockRejectedValue(new Error('db unavailable')),
          },
        },
      )

      const response = await handler(req)
      expect(response.status).toBe(200)
      const body = await response.json()
      expect(body.success).toBe(true)
    })

    it('auto-create: creates a new user when autoCreateUsers is enabled and none exists', async () => {
      // Off by default since 0.3.0: self-registration is an explicit opt-in.
      const endpoints = createMagicLinkEndpoints(
        resolveOptions({
          magicLink: { autoCreateUsers: true },
          serverURL: 'http://localhost:3006',
        }),
      )
      const handler = endpoints[0].handler

      const mockCreate = vi.fn().mockResolvedValue({ id: 'new-user', email: 'newuser@example.com' })
      const req = makeReq(
        { email: 'newuser@example.com' },
        {
          payload: {
            create: mockCreate,
            find: vi.fn().mockResolvedValue({ docs: [] }),
          },
        },
      )

      const response = await handler(req)
      expect(response.status).toBe(200)
      const body = await response.json()
      expect(body.success).toBe(true)
      expect(mockCreate).toHaveBeenCalledWith(
        expect.objectContaining({
          collection: 'users',
          data: expect.objectContaining({ email: 'newuser@example.com' }),
        }),
      )
    })

    it('should reject an invalid email with 400', async () => {
      const endpoints = createMagicLinkEndpoints(mockOptions)
      const handler = endpoints[0].handler

      const req = makeReq({ email: 'not-an-email' })

      const response = await handler(req)
      expect(response.status).toBe(400)
    })

    it('should enforce rate limiting after the configured number of requests', async () => {
      const endpoints = createMagicLinkEndpoints(mockOptions)
      const handler = endpoints[0].handler

      const ip = uniqueIp()
      const makeFixedIpReq = () =>
        ({
          headers: new Headers({ 'x-forwarded-for': ip }),
          json: async () => ({ email: 'ratelimit@example.com' }),
          payload: {
            create: vi.fn(),
            find: vi
              .fn()
              .mockResolvedValue({ docs: [{ id: 'user-1', email: 'ratelimit@example.com' }] }),
            logger: { error: vi.fn(), info: vi.fn(), warn: vi.fn() },
            sendEmail: vi.fn().mockResolvedValue(undefined),
          },
        }) as unknown as PayloadRequest

      // magicLinkRateLimit allows 5 requests per 15 minute window.
      let lastResponse
      for (let i = 0; i < 6; i++) {
        lastResponse = await handler(makeFixedIpReq())
      }

      expect(lastResponse!.status).toBe(429)
      const body = await lastResponse!.json()
      expect(body.error).toBe('Too many requests')
    })
  })

  describe('/auth/magic-link/verify', () => {
    it('should return 400 when token is missing', async () => {
      const endpoints = createMagicLinkEndpoints(mockOptions)
      const handler = endpoints[1].handler

      const req = makeReq({})
      const response = await handler(req)
      expect(response.status).toBe(400)
    })

    it('should return 401 for an invalid/unparseable token', async () => {
      const endpoints = createMagicLinkEndpoints(mockOptions)
      const handler = endpoints[1].handler

      const req = makeReq({ token: 'not-a-valid-jwt' })
      const response = await handler(req)
      expect(response.status).toBe(401)
      const body = await response.json()
      expect(body.error).toBe('Invalid or expired magic link')
    })

    describe('single use (hashed token record)', () => {
      async function setup() {
        const { payload, store } = createMockPayload()
        store.users.push({ id: 'user-replay', email: 'replay@example.com', role: 'admin' })

        const sendEmail = vi.fn().mockResolvedValue(undefined)
        ;(payload as unknown as { sendEmail: unknown }).sendEmail = sendEmail

        const options = resolveOptions({
          access: { allowAllExistingUsers: true },
          serverURL: 'http://localhost:3006',
        })
        const [request, verify] = createMagicLinkEndpoints(options)

        const asRequest = (body: unknown) =>
          makeRequest({ body, headers: { 'x-forwarded-for': uniqueIp() }, payload })

        await request.handler(asRequest({ email: 'replay@example.com' }))
        await vi.waitFor(() => expect(sendEmail).toHaveBeenCalledTimes(1))

        const html = String((sendEmail.mock.calls[0][0] as { html: string }).html)
        const token = new URL(/href="([^"]+)"/.exec(html)![1]).searchParams.get('token')!

        return { asRequest, store, token, verify: verify.handler }
      }

      it('stores only a hash of the token and starts a native session on the first use', async () => {
        const { asRequest, store, token, verify } = await setup()

        expect(store['magic-link-tokens']).toHaveLength(1)
        expect(JSON.stringify(store['magic-link-tokens'])).not.toContain(token)

        const response = await verify(asRequest({ token }))

        expect(response.status).toBe(200)
        expect(
          response.headers.getSetCookie().some((cookie) => cookie.startsWith('payload-token=')),
        ).toBe(true)
        expect(store.users[0].sessions).toHaveLength(1)
      })

      it('rejects the token on second use', async () => {
        const { asRequest, token, verify } = await setup()

        expect((await verify(asRequest({ token }))).status).toBe(200)
        expect((await verify(asRequest({ token }))).status).toBe(401)
      })

      it('rejects an expired token', async () => {
        const { asRequest, store, token, verify } = await setup()
        store['magic-link-tokens'][0].expiresAt = new Date(Date.now() - 1000).toISOString()

        expect((await verify(asRequest({ token }))).status).toBe(401)
      })

      it('lets only one of two concurrent verifications through', async () => {
        const { asRequest, store, token, verify } = await setup()

        const responses = await Promise.all([
          verify(asRequest({ token })),
          verify(asRequest({ token })),
        ])

        expect(responses.map((response) => response.status).sort()).toEqual([200, 401])
        expect(store.users[0].sessions).toHaveLength(1)
      })
    })
  })
})
