import type { PayloadRequest } from 'payload'

import { describe, expect, it } from 'vitest'

import {
  createMockPayload,
  makeRequest,
  type MockPayload,
} from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import { createRevokeSessionsOnAccessChangeHook } from './accessChange.js'

function options(access: NonNullable<Parameters<typeof resolveOptions>[0]>['access']) {
  return resolveOptions({ access, serverURL: 'https://example.com' })
}

interface Harness {
  payload: MockPayload
  req: PayloadRequest
  store: ReturnType<typeof createMockPayload>['store']
}

function harness(): Harness {
  const { payload, store } = createMockPayload()
  store.users.push({
    id: 'user-1',
    email: 'member@example.com',
    role: 'admin',
    sessions: [{ id: 'session-1', createdAt: new Date().toISOString() }],
  })

  return { payload, req: makeRequest({ payload }), store }
}

function run(
  h: Harness,
  args: {
    data?: Record<string, unknown>
    doc?: Record<string, unknown>
    operation?: 'create' | 'update'
    previousDoc?: Record<string, unknown>
  },
  access: NonNullable<Parameters<typeof resolveOptions>[0]>['access'] = { allowedRoles: ['admin'] },
) {
  const hook = createRevokeSessionsOnAccessChangeHook(options(access))

  const doc = args.doc ?? { id: 'user-1', email: 'member@example.com', role: 'admin' }

  return hook({
    collection: { slug: 'users' } as never,
    // The incoming patch; by default the same fields as the saved document.
    data: (args.data ?? doc) as never,
    doc: doc as never,
    operation: args.operation ?? 'update',
    previousDoc: (args.previousDoc ?? {
      id: 'user-1',
      email: 'member@example.com',
      role: 'admin',
    }) as never,
    req: h.req,
  } as never)
}

describe('patch-based comparison', () => {
  it('ignores tracked fields that are not part of the incoming patch', async () => {
    const h = harness()

    // `doc` lost `role` (select / read access); the patch only renames the user.
    await run(h, {
      data: { name: 'Renamed' },
      doc: { id: 'user-1', name: 'Renamed' },
      previousDoc: { id: 'user-1', email: 'member@example.com', role: 'admin' },
    })

    expect(h.store.users[0].sessions).toHaveLength(1)
  })

  it('revokes when the patch changes a tracked field', async () => {
    const h = harness()

    await run(h, {
      data: { role: 'editor' },
      doc: { id: 'user-1' },
      previousDoc: { id: 'user-1', email: 'member@example.com', role: 'admin' },
    })

    expect(h.store.users[0].sessions).toEqual([])
  })
})

describe('access.revokeSessionsOnFields', () => {
  it('also revokes when an extra field the isAllowed rule depends on changes', async () => {
    const h = harness()

    await run(
      h,
      {
        doc: {
          id: 'user-1',
          email: 'member@example.com',
          role: 'admin',
          sessions: [{ id: 's' }],
          status: 'suspended',
        },
        previousDoc: { id: 'user-1', email: 'member@example.com', role: 'admin', status: 'active' },
      },
      { allowedRoles: ['admin'], revokeSessionsOnFields: ['status'] },
    )

    expect(h.store.users[0].sessions).toEqual([])
  })

  it('does not revoke for an unlisted field', async () => {
    const h = harness()

    await run(h, {
      doc: { id: 'user-1', email: 'member@example.com', role: 'admin', status: 'suspended' },
      previousDoc: { id: 'user-1', email: 'member@example.com', role: 'admin', status: 'active' },
    })

    expect(h.store.users[0].sessions).toHaveLength(1)
  })
})

describe('createRevokeSessionsOnAccessChangeHook', () => {
  it('revokes every session when the role changes', async () => {
    const h = harness()

    await run(h, {
      doc: { id: 'user-1', email: 'member@example.com', role: 'viewer', sessions: [{ id: 's' }] },
    })

    expect(h.store.users[0].sessions).toEqual([])
  })

  it('revokes when a relationship role changes', async () => {
    const h = harness()
    h.store.users[0].role = undefined

    await run(
      h,
      {
        doc: {
          id: 'user-1',
          roles: [{ id: 'role-2' }],
          sessions: [{ id: 's' }],
        },
        previousDoc: { id: 'user-1', roles: [{ id: 'role-1' }] },
      },
      { allowedRoles: ['admin'], roleFields: ['roles'] },
    )

    expect(h.store.users[0].sessions).toEqual([])
  })

  it('ignores a relationship that only changed representation (id vs. populated doc)', async () => {
    const h = harness()

    await run(
      h,
      {
        doc: {
          id: 'user-1',
          roles: [{ id: 'role-1', name: 'Administrator' }],
          sessions: [{ id: 's' }],
        },
        previousDoc: { id: 'user-1', roles: ['role-1'] },
      },
      { allowedRoles: ['admin'], roleFields: ['roles'] },
    )

    expect(h.store.users[0].sessions).toHaveLength(1)
  })

  it('revokes when the email changes', async () => {
    const h = harness()

    await run(h, {
      doc: { id: 'user-1', email: 'new@example.com', sessions: [{ id: 's' }] },
      previousDoc: { id: 'user-1', email: 'member@example.com' },
    })

    expect(h.store.users[0].sessions).toEqual([])
  })

  it('ignores a pure casing change of the email', async () => {
    const h = harness()

    await run(h, {
      doc: { id: 'user-1', email: 'Member@Example.com', sessions: [{ id: 's' }] },
      previousDoc: { id: 'user-1', email: 'member@example.com' },
    })

    expect(h.store.users[0].sessions).toHaveLength(1)
  })

  it('does not touch sessions when only unrelated fields changed', async () => {
    const h = harness()

    await run(h, {
      doc: { id: 'user-1', email: 'member@example.com', lastLoginAt: 'now', role: 'admin' },
      previousDoc: { id: 'user-1', email: 'member@example.com', role: 'admin' },
    })

    expect(h.store.users[0].sessions).toHaveLength(1)
  })

  it('does nothing on create', async () => {
    const h = harness()

    await run(h, {
      doc: { id: 'user-1', email: 'new@example.com', sessions: [{ id: 's' }] },
      operation: 'create',
    })

    expect(h.store.users[0].sessions).toHaveLength(1)
  })

  it('revokes even when the updated doc does not expose `sessions` (change made by another user)', async () => {
    const h = harness()

    // Payload strips `sessions` from the doc unless the acting user is the owner.
    await run(h, { doc: { id: 'user-1', email: 'member@example.com', role: 'viewer' } })

    expect(h.store.users[0].sessions).toEqual([])
  })

  it('can be switched off', async () => {
    const h = harness()

    await run(
      h,
      {
        doc: { id: 'user-1', email: 'member@example.com', role: 'viewer', sessions: [{ id: 's' }] },
      },
      { allowedRoles: ['admin'], revokeSessionsOnAccessChange: false },
    )

    expect(h.store.users[0].sessions).toHaveLength(1)
  })
})
