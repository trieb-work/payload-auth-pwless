import type { Field, FieldAccess, PayloadRequest } from 'payload'

import { describe, expect, it } from 'vitest'

import { resolveOptions } from '../types.js'
import { buildUserFields } from './userFields.js'

function fieldNamed(
  fields: Field[],
  name: string,
): { access?: Record<string, FieldAccess> } & Field {
  const field = fields.find((entry) => 'name' in entry && entry.name === name)

  if (!field) {
    throw new Error(`field ${name} not found`)
  }

  return field as { access?: Record<string, FieldAccess> } & Field
}

function run(access: FieldAccess | undefined, args: { id?: string; user?: { id: string } | null }) {
  return access?.({
    id: args.id,
    req: { user: args.user ?? null } as unknown as PayloadRequest,
  } as never)
}

const fields = buildUserFields(
  resolveOptions({
    contexts: { app: {}, backoffice: {} },
    enableOAuth: true,
    serverURL: 'https://example.com',
  }),
)

describe('plugin-managed user fields (field-level access)', () => {
  it.each(['socialAccounts', 'lastLoginAt', 'lastLoginIp'])(
    'denies every REST write to %s, for the owner and for others',
    (name) => {
      const { access } = fieldNamed(fields, name)

      expect(access).toBeDefined()

      for (const operation of ['create', 'update'] as const) {
        expect(run(access![operation], { id: 'user-1', user: { id: 'user-1' } })).toBe(false)
        expect(run(access![operation], { id: 'user-1', user: { id: 'admin-1' } })).toBe(false)
        expect(run(access![operation], { user: null })).toBe(false)
      }
    },
  )

  it('does not restrict reading them (the admin panel shows linked accounts)', () => {
    for (const name of ['socialAccounts', 'lastLoginAt', 'lastLoginIp']) {
      expect(fieldNamed(fields, name).access?.read).toBeUndefined()
    }
  })

  it('does not let a user change their own application context', () => {
    const { access } = fieldNamed(fields, 'applicationContext')

    expect(run(access!.update, { id: 'user-1', user: { id: 'user-1' } })).toBe(false)
    // Ids may be numbers in the database and strings on the request.
    expect(run(access!.update, { id: '7', user: { id: 7 } as unknown as { id: string } })).toBe(
      false,
    )
  })

  it('leaves editing other users to the collection access rules', () => {
    const { access } = fieldNamed(fields, 'applicationContext')

    expect(run(access!.update, { id: 'user-1', user: { id: 'admin-1' } })).toBe(true)
    expect(run(access!.create, { user: { id: 'admin-1' } })).toBe(true)
  })

  it('does not let anonymous requests choose an application context', () => {
    const { access } = fieldNamed(fields, 'applicationContext')

    expect(run(access!.create, { user: null })).toBe(false)
    expect(run(access!.update, { id: 'user-1', user: null })).toBe(false)
  })
})
