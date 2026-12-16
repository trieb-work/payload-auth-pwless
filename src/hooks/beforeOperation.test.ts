import type { PayloadRequest } from 'payload'

import { describe, expect, it, vi } from 'vitest'

import {
  createMockPayload,
  makeRequest,
  type MockPayload,
} from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import { createBeforeOperationGuard } from './beforeOperation.js'

const SERVER_URL = 'http://localhost:3006'

interface Harness {
  payload: MockPayload
  store: ReturnType<typeof createMockPayload>['store']
}

function harness(args: { role?: string } = {}): Harness {
  const { payload, store } = createMockPayload({ dbName: 'mongoose' })
  store.users.push({
    id: 'user-1',
    email: 'member@example.com',
    role: args.role ?? 'admin',
    sessions: [{ id: 'session-1', createdAt: new Date().toISOString() }],
  })
  return { payload, store }
}

function run(
  options: ReturnType<typeof resolveOptions>,
  operation: string,
  req: PayloadRequest,
  args: Record<string, unknown> = {},
) {
  const hook = createBeforeOperationGuard(options) as unknown as (arg: unknown) => Promise<unknown>

  return hook({ args, collection: {}, context: {}, operation, overrideAccess: false, req })
}

function refreshRequest(h: Harness, user?: null | Record<string, unknown>): PayloadRequest {
  return makeRequest({
    payload: h.payload,
    reqUser:
      user === undefined ?
        { id: 'user-1', _sid: 'session-1', collection: 'users', email: 'member@example.com' }
      : user,
  })
}

function resetRequest(h: Harness, ip = '10.0.0.1', url?: string): PayloadRequest {
  return makeRequest({
    headers: { 'x-forwarded-for': ip },
    payload: h.payload,
    reqUser: null,
    url,
  })
}

describe('beforeOperation guard: refresh (native /api/users/refresh-token)', () => {
  const rules = resolveOptions({ access: { allowedRoles: ['admin'] }, serverURL: SERVER_URL })

  it('lets a refresh through while the access rules still pass', async () => {
    const h = harness()

    await expect(run(rules, 'refresh', refreshRequest(h))).resolves.toBeUndefined()
    expect(h.store.users[0].sessions).toHaveLength(1)
  })

  it('denies the refresh and revokes every session once the rules no longer pass', async () => {
    const h = harness({ role: 'viewer' })

    await expect(run(rules, 'refresh', refreshRequest(h))).rejects.toMatchObject({ status: 401 })
    expect(h.store.users[0].sessions).toEqual([])
  })

  it('revokes outside the operation transaction, which the rejection aborts', async () => {
    const h = harness({ role: 'viewer' })
    const updateOne = vi.spyOn(h.payload.db, 'updateOne')

    await expect(run(rules, 'refresh', refreshRequest(h))).rejects.toBeDefined()

    expect(updateOne).toHaveBeenCalledTimes(1)
    expect(updateOne.mock.calls[0][0].req).toBeUndefined()
  })

  it('evaluates an async isAllowed with method "refresh" on every refresh', async () => {
    const isAllowed = vi.fn().mockResolvedValue(false)
    const h = harness()

    await expect(
      run(
        resolveOptions({ access: { isAllowed }, serverURL: SERVER_URL }),
        'refresh',
        refreshRequest(h),
      ),
    ).rejects.toMatchObject({ status: 401 })

    expect(isAllowed).toHaveBeenCalledWith(expect.objectContaining({ method: 'refresh' }))
    expect(h.store.users[0].sessions).toEqual([])
  })

  it('honours a relationship role', async () => {
    const h = harness()
    h.store.users[0].role = undefined
    h.store.users[0].roles = [{ id: 'role-1', name: 'Administrator', slug: 'admin' }]

    await expect(
      run(
        resolveOptions({
          access: { allowedRoles: ['admin'], roleFields: ['roles'] },
          serverURL: SERVER_URL,
        }),
        'refresh',
        refreshRequest(h),
      ),
    ).resolves.toBeUndefined()
  })

  it('fails closed without revoking anything when the user cannot be loaded', async () => {
    const h = harness()
    ;(h.payload as unknown as { findByID: unknown }).findByID = async () => {
      throw new Error('read failed')
    }

    await expect(run(rules, 'refresh', refreshRequest(h))).rejects.toMatchObject({ status: 401 })
    // A transient database error must not nuke every session.
    expect(h.store.users[0].sessions).toHaveLength(1)
  })

  it('leaves a request without a session to Payload, which answers 403 itself', async () => {
    const h = harness()

    await expect(run(rules, 'refresh', refreshRequest(h, null))).resolves.toBeUndefined()
  })

  it('ignores a session of another auth collection', async () => {
    const h = harness({ role: 'viewer' })

    await expect(
      run(rules, 'refresh', refreshRequest(h, { id: 'user-1', collection: 'customers' })),
    ).resolves.toBeUndefined()
    expect(h.store.users[0].sessions).toHaveLength(1)
  })
})

describe('beforeOperation guard: password endpoints', () => {
  const disabled = resolveOptions({
    access: { allowAllExistingUsers: true },
    serverURL: SERVER_URL,
  })
  const enabled = resolveOptions({
    access: { allowAllExistingUsers: true },
    passwordLogin: { enabled: true },
    serverURL: SERVER_URL,
  })

  it('defaults to password login off', () => {
    expect(disabled.passwordLogin.enabled).toBe(false)
  })

  it.each(['login', 'forgotPassword', 'resetPassword'])(
    'rejects %s with 403 while password login is off',
    async (operation) => {
      const h = harness()

      await expect(
        run(disabled, operation, resetRequest(h), { data: { email: 'member@example.com' } }),
      ).rejects.toMatchObject({ status: 403 })
    },
  )

  it('rejects Payload first-user registration while password login is off', async () => {
    const h = harness()

    await expect(
      run(
        disabled,
        'create',
        resetRequest(h, '10.0.0.1', 'http://localhost:3006/api/users/first-register'),
      ),
    ).rejects.toMatchObject({ status: 403 })
  })

  it('rejects the GraphQL registerFirstUser mutation on an empty users collection', async () => {
    const h = harness()
    h.store.users.length = 0

    await expect(
      run(disabled, 'create', resetRequest(h, '10.0.0.1', 'http://localhost:3006/api/graphql')),
    ).rejects.toMatchObject({ status: 403 })
  })

  it.each([
    ['a Next basePath', 'http://localhost:3006/app/api/graphql'],
    ['a trailing slash', 'http://localhost:3006/api/graphql/'],
  ])('rejects the GraphQL first-user create behind %s', async (_label, url) => {
    const h = harness()
    h.store.users.length = 0

    await expect(run(disabled, 'create', resetRequest(h, '10.0.0.1', url))).rejects.toMatchObject({
      status: 403,
    })
  })

  it('treats req.payloadAPI === GraphQL as a GraphQL request whatever the path', async () => {
    const h = harness()
    h.store.users.length = 0
    const req = resetRequest(h, '10.0.0.1', 'http://localhost:3006/somewhere/else')
    ;(req as { payloadAPI?: string }).payloadAPI = 'GraphQL'

    await expect(run(disabled, 'create', req)).rejects.toMatchObject({ status: 403 })
  })

  it('rejects the REST first-register route with a trailing slash', async () => {
    const h = harness()

    await expect(
      run(
        disabled,
        'create',
        resetRequest(h, '10.0.0.1', 'http://localhost:3006/api/users/first-register/'),
      ),
    ).rejects.toMatchObject({ status: 403 })
  })

  it('lets an anonymous GraphQL create through once a user exists', async () => {
    const h = harness()

    await expect(
      run(disabled, 'create', resetRequest(h, '10.0.0.1', 'http://localhost:3006/api/graphql')),
    ).resolves.toBeUndefined()
  })

  it('does not touch an ordinary document create', async () => {
    const h = harness()

    await expect(
      run(disabled, 'create', resetRequest(h, '10.0.0.1', 'http://localhost:3006/api/users')),
    ).resolves.toBeUndefined()
  })

  it('lets login and reset through when password login is on (access rules apply in beforeLogin)', async () => {
    const h = harness()

    await expect(run(enabled, 'login', resetRequest(h))).resolves.toBeUndefined()
    await expect(run(enabled, 'resetPassword', resetRequest(h))).resolves.toBeUndefined()
  })

  describe('forgot-password rate limiting (password login on)', () => {
    const limited = resolveOptions({
      access: { allowAllExistingUsers: true },
      passwordLogin: { enabled: true },
      rateLimit: {
        passwordResetPerEmail: { max: 2, windowSeconds: 900 },
        passwordResetPerIp: { max: 100, windowSeconds: 900 },
      },
      serverURL: SERVER_URL,
    })

    it('limits requests per address, whatever the client IP', async () => {
      const h = harness()
      const data = { email: 'Victim@Example.com' }

      await run(limited, 'forgotPassword', resetRequest(h, '10.0.1.1'), { data })
      await run(limited, 'forgotPassword', resetRequest(h, '10.0.1.2'), { data })

      await expect(
        run(limited, 'forgotPassword', resetRequest(h, '10.0.1.3'), {
          data: { email: 'victim@example.com' },
        }),
      ).rejects.toMatchObject({ status: 429 })
    })

    it('counts addresses that do not exist exactly like existing ones (no account oracle)', async () => {
      const h = harness()
      const data = { email: 'nobody@example.com' }

      await run(limited, 'forgotPassword', resetRequest(h, '10.0.2.1'), { data })
      await run(limited, 'forgotPassword', resetRequest(h, '10.0.2.2'), { data })

      await expect(
        run(limited, 'forgotPassword', resetRequest(h, '10.0.2.3'), { data }),
      ).rejects.toMatchObject({ status: 429 })
    })

    it('limits requests per client IP across addresses', async () => {
      const h = harness()
      const perIp = resolveOptions({
        access: { allowAllExistingUsers: true },
        passwordLogin: { enabled: true },
        rateLimit: {
          passwordResetPerEmail: { max: 100, windowSeconds: 900 },
          passwordResetPerIp: { max: 2, windowSeconds: 900 },
        },
        serverURL: SERVER_URL,
      })

      for (const index of [1, 2]) {
        await run(perIp, 'forgotPassword', resetRequest(h, '10.0.3.9'), {
          data: { email: `user${index}@example.com` },
        })
      }

      await expect(
        run(perIp, 'forgotPassword', resetRequest(h, '10.0.3.9'), {
          data: { email: 'user3@example.com' },
        }),
      ).rejects.toMatchObject({ status: 429 })
    })

    it('shares one bucket for requests without a trusted IP, whatever the User-Agent says', async () => {
      const h = harness()
      const perIp = resolveOptions({
        access: { allowAllExistingUsers: true },
        passwordLogin: { enabled: true },
        rateLimit: {
          clientIpHeaders: [],
          passwordResetPerEmail: { max: 100, windowSeconds: 900 },
          passwordResetPerIp: { max: 2, windowSeconds: 900 },
        },
        serverURL: SERVER_URL,
      })

      const withAgent = (agent: string) =>
        makeRequest({
          headers: { 'user-agent': agent },
          payload: h.payload,
          reqUser: null,
        })

      await run(perIp, 'forgotPassword', withAgent('agent-a'), { data: { email: 'a@example.com' } })
      await run(perIp, 'forgotPassword', withAgent('agent-b'), { data: { email: 'b@example.com' } })

      await expect(
        run(perIp, 'forgotPassword', withAgent('agent-c'), { data: { email: 'c@example.com' } }),
      ).rejects.toMatchObject({ status: 429 })
    })
  })
})

describe('beforeOperation guard: unrelated operations', () => {
  it('passes everything else through untouched', async () => {
    const h = harness()
    const options = resolveOptions({ serverURL: SERVER_URL })

    for (const operation of ['read', 'update', 'delete', 'count']) {
      await expect(run(options, operation, resetRequest(h))).resolves.toBeUndefined()
    }
  })
})
