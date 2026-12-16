import { describe, expect, it } from 'vitest'

import { createMockPayload, makeRequest } from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import { createLogoutEndpoints } from './logout.js'

const options = resolveOptions({ serverURL: 'http://localhost:3006' })

function endpoints() {
  const created = createLogoutEndpoints(options)
  return {
    logout: created.find((endpoint) => endpoint.path === '/auth/logout')!.handler,
    logoutAll: created.find((endpoint) => endpoint.path === '/auth/logout-all')!.handler,
  }
}

describe('POST /api/auth/logout', () => {
  it('expires the session cookies even when no session exists', async () => {
    const { payload } = createMockPayload()
    const req = makeRequest({ body: {}, payload })

    const response = await endpoints().logout(req)

    expect(response.status).toBe(200)
    expect(response.headers.get('Cache-Control')).toBe('no-store')

    const cookies = response.headers.getSetCookie()
    const payloadToken = cookies.find((cookie) => cookie.startsWith('payload-token='))!
    const legacy = cookies.find((cookie) => cookie.startsWith('refresh-token='))!

    expect(payloadToken).toContain('payload-token=;')
    // Payload's own expired-cookie helper sets `Expires` in the past.
    expect(payloadToken).toContain('Expires=')
    expect(payloadToken).toContain('HttpOnly=true')
    expect(payloadToken).toContain('Path=/')

    expect(new Date(payloadToken.match(/Expires=([^;]+)/)![1]).getTime()).toBeLessThan(Date.now())

    // The v0.2.0 long-lived refresh cookie is cleared so upgrades lose it.
    expect(legacy).toContain('Max-Age=0')
  })

  it('is not blocked by a missing session (idempotent)', async () => {
    const { payload } = createMockPayload()
    const first = await endpoints().logout(makeRequest({ body: {}, payload }))
    const second = await endpoints().logout(makeRequest({ body: {}, payload }))

    expect(first.status).toBe(200)
    expect(second.status).toBe(200)
  })
})

describe('POST /api/auth/logout-all', () => {
  it('requires authentication', async () => {
    const { payload } = createMockPayload()

    const response = await endpoints().logoutAll(makeRequest({ body: {}, payload }))

    expect(response.status).toBe(401)
  })

  it('clears every session of the user and expires the cookie', async () => {
    const { payload, store } = createMockPayload()
    store.users.push({
      id: 'user-1',
      email: 'member@example.com',
      sessions: [
        { id: 'sid-1', expiresAt: new Date(Date.now() + 1e6).toISOString() },
        { id: 'sid-2', expiresAt: new Date(Date.now() + 1e6).toISOString() },
      ],
    })

    const req = makeRequest({
      body: {},
      payload,
      reqUser: { id: 'user-1', collection: 'users', email: 'member@example.com' },
    })

    const response = await endpoints().logoutAll(req)

    expect(response.status).toBe(200)
    expect(store.users[0].sessions).toEqual([])
    expect(
      response.headers
        .getSetCookie()
        .some((cookie) => cookie.startsWith('payload-token=') && cookie.includes('Expires=')),
    ).toBe(true)
  })
})
