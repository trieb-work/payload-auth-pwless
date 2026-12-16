import type { PayloadRequest } from 'payload'

import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('payload', async (importOriginal) => {
  const actual = await importOriginal<typeof import('payload')>()
  return { ...actual, refreshOperation: vi.fn() }
})

import { refreshOperation } from 'payload'

import {
  createMockPayload,
  makeRequest,
  type MockPayload,
} from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import { createRefreshEndpoints } from './refresh.js'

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
    email: 'member@example.com',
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
        { id: 'user-1', _sid: 'session-1', collection: 'users', email: 'member@example.com' }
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

  it('answers 401 when the operation rejects the refresh (access rules run inside it)', async () => {
    // The access rules are enforced by the users collection's `beforeOperation`
    // hook, which Payload's `refreshOperation` runs — so a denial reaches this
    // wrapper as a rejected operation, exactly as it does for the native
    // `/api/users/refresh-token` endpoint (see `hooks/beforeOperation.test.ts`).
    vi.mocked(refreshOperation).mockRejectedValueOnce(new Error('denied'))
    const h = harness()

    const response = await handler()(request(h))

    expect(response.status).toBe(401)
    expect(response.headers.getSetCookie()).toHaveLength(0)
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
