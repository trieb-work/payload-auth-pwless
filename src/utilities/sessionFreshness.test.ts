import type { PayloadRequest } from 'payload'

import { describe, expect, it } from 'vitest'

import { createMockPayload } from '../../tests/helpers/mockPayload.js'
import { checkSessionFreshness, sessionAgeSeconds } from './sessionFreshness.js'

function request(payload: unknown, sid?: string): PayloadRequest {
  return {
    headers: new Headers({ host: 'localhost:3000' }),
    payload,
    user:
      sid ?
        { id: 'user-1', _sid: sid, collection: 'users' }
      : { id: 'user-1', collection: 'users' },
  } as unknown as PayloadRequest
}

function harness(sessions: { createdAt: string; id: string }[]) {
  const { payload, store } = createMockPayload()

  store.users.push({
    id: 'user-1',
    email: 'member@example.com',
    sessions: sessions as never,
  })

  return { payload, store }
}

describe('sessionAgeSeconds', () => {
  it('computes the age of the matching session', () => {
    const now = Date.now()
    const sessions = [
      { id: 's1', createdAt: new Date(now - 120_000).toISOString() },
      { id: 's2', createdAt: new Date(now - 10_000).toISOString() },
    ]

    expect(sessionAgeSeconds(sessions, 's1', now)).toBe(120)
    expect(sessionAgeSeconds(sessions, 's2', now)).toBe(10)
  })

  it('returns null when the session or its timestamp is unknown', () => {
    expect(sessionAgeSeconds([{ id: 's1' }], 's1')).toBeNull()
    expect(
      sessionAgeSeconds([{ id: 's1', createdAt: new Date().toISOString() }], 'nope'),
    ).toBeNull()
    expect(sessionAgeSeconds(undefined, 's1')).toBeNull()
    expect(
      sessionAgeSeconds([{ id: 's1', createdAt: new Date().toISOString() }], undefined),
    ).toBeNull()
  })
})

describe('checkSessionFreshness', () => {
  it('accepts a session inside the window', async () => {
    const { payload } = harness([
      { id: 's1', createdAt: new Date(Date.now() - 60_000).toISOString() },
    ])

    await expect(
      checkSessionFreshness({
        maxAgeSeconds: 600,
        payload: payload as never,
        req: request(payload, 's1'),
        userId: 'user-1',
        usersSlug: 'users',
      }),
    ).resolves.toMatchObject({ fresh: true, reason: 'fresh' })
  })

  it('rejects a session older than the window', async () => {
    const { payload } = harness([
      { id: 's1', createdAt: new Date(Date.now() - 3600_000).toISOString() },
    ])

    await expect(
      checkSessionFreshness({
        maxAgeSeconds: 600,
        payload: payload as never,
        req: request(payload, 's1'),
        userId: 'user-1',
        usersSlug: 'users',
      }),
    ).resolves.toMatchObject({ fresh: false, reason: 'session-too-old' })
  })

  it('fails closed when there is no sid or the session is gone', async () => {
    const { payload } = harness([{ id: 's1', createdAt: new Date().toISOString() }])

    await expect(
      checkSessionFreshness({
        maxAgeSeconds: 600,
        payload: payload as never,
        req: request(payload),
        userId: 'user-1',
        usersSlug: 'users',
      }),
    ).resolves.toMatchObject({ fresh: false, reason: 'session-unknown' })

    await expect(
      checkSessionFreshness({
        maxAgeSeconds: 600,
        payload: payload as never,
        req: request(payload, 'other-sid'),
        userId: 'user-1',
        usersSlug: 'users',
      }),
    ).resolves.toMatchObject({ fresh: false, reason: 'session-unknown' })
  })

  it('treats a zero/omitted limit as disabled', async () => {
    const { payload } = harness([])

    await expect(
      checkSessionFreshness({
        maxAgeSeconds: 0,
        payload: payload as never,
        req: request(payload),
        userId: 'user-1',
        usersSlug: 'users',
      }),
    ).resolves.toMatchObject({ fresh: true })
  })
})
