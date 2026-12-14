import type { PayloadRequest } from 'payload'

import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('payload', async (importOriginal) => {
  const actual = await importOriginal<typeof import('payload')>()
  return { ...actual, refreshOperation: vi.fn() }
})

import { refreshOperation } from 'payload'

import { createMockPayload, makeRequest, type MockPayload } from '../../tests/helpers/mockPayload'
import { resolveOptions } from '../types'
import { createRefreshEndpoints } from './refresh'

const SERVER_URL = 'http://localhost:3006'

function handler(
  options = resolveOptions({ access: { allowAllExistingUsers: true }, serverURL: SERVER_URL }),
) {
  return createRefreshEndpoints(options)[0].handler
}

interface Harness {
  payload: MockPayload
  store: ReturnType<typeof createMockPayload>['store']
}

function harness(args: { role?: string } = {}): Harness {
  const { payload, store } = createMockPayload()
  store.users.push({
    id: 'user-1',
    email: 'staff@example.com',
    role: args.role ?? 'admin',
    sessions: [{ id: 'session-1', createdAt: new Date().toISOString() }],
  })
  return { payload, store }
}

function request(h: Harness, user?: null | Record<string, unknown>): PayloadRequest {
  return makeRequest({
    payload: h.payload,
    reqUser:
      user === undefined ?
        { id: 'user-1', _sid: 'session-1', collection: 'users', email: 'staff@example.com' }
      : user,
  })
}

beforeEach(() => {
  vi.mocked(refreshOperation).mockReset()
  vi.mocked(refreshOperation).mockResolvedValue({
    exp: 999,
    refreshedToken: 'refreshed-token',
  } as never)
})

describe('POST /api/auth/refresh', () => {
  it('refreshes a session whose access rule still passes', async () => {
    const h = harness()

    const response = await handler()(request(h))

    expect(response.status).toBe(200)
    expect(refreshOperation).toHaveBeenCalledTimes(1)
    const cookies = response.headers.getSetCookie()
    expect(cookies.some((cookie) => cookie.startsWith('payload-token='))).toBe(true)
  })

  it('re-checks the access rules and revokes the sessions when they no longer pass', async () => {
    // A user who lost the role that granted access must not be able to keep
    // extending the session until somebody clears `sessions` by hand.
    const h = harness({ role: 'viewer' })

    const response = await handler(
      resolveOptions({ access: { allowedRoles: ['admin'] }, serverURL: SERVER_URL }),
    )(request(h))

    expect(response.status).toBe(401)
    expect(refreshOperation).not.toHaveBeenCalled()
    expect(h.store.users[0].sessions).toEqual([])
  })

  it('re-checks an async isAllowed on every refresh', async () => {
    const isAllowed = vi.fn().mockResolvedValue(false)
    const h = harness()

    const response = await handler(
      resolveOptions({ access: { isAllowed }, serverURL: SERVER_URL }),
    )(request(h))

    expect(response.status).toBe(401)
    expect(isAllowed).toHaveBeenCalledWith(expect.objectContaining({ method: 'refresh' }))
    expect(h.store.users[0].sessions).toEqual([])
  })

  it('honours a relationship role on refresh', async () => {
    const h = harness()
    h.store.users[0].role = undefined
    h.store.users[0].roles = [{ id: 'role-1', name: 'Administrator', slug: 'admin' }]

    const response = await handler(
      resolveOptions({
        access: { allowedRoles: ['admin'], roleFields: ['roles'] },
        serverURL: SERVER_URL,
      }),
    )(request(h))

    expect(response.status).toBe(200)
  })

  it('rejects a request without a session of the plugin users collection', async () => {
    const h = harness()

    const response = await handler()(request(h, null))

    expect(response.status).toBe(401)
    expect(refreshOperation).not.toHaveBeenCalled()
  })

  it('rejects a session from another auth collection', async () => {
    const h = harness()

    const response = await handler()(
      request(h, { id: 'user-1', collection: 'customers', email: 'shopper@example.com' }),
    )

    expect(response.status).toBe(401)
  })

  it('fails closed without revoking anything when the user cannot be loaded', async () => {
    const h = harness()
    ;(h.payload as unknown as { findByID: unknown }).findByID = async () => {
      throw new Error('read failed')
    }

    const response = await handler()(request(h))

    expect(response.status).toBe(401)
    expect(refreshOperation).not.toHaveBeenCalled()
    // A transient database error must not nuke every session.
    expect(h.store.users[0].sessions).toHaveLength(1)
  })

  it('rate limits refreshes per client', async () => {
    const h = harness()
    const limited = createRefreshEndpoints(
      resolveOptions({ access: { allowAllExistingUsers: true }, serverURL: SERVER_URL }),
    )[0].handler

    let last: Response | undefined
    for (let i = 0; i < 122; i += 1) {
      last = await limited(request(h))
    }

    expect(last!.status).toBe(429)
  })
})
