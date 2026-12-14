import type { Payload } from 'payload'

import { describe, expect, it, vi } from 'vitest'

import { createMockPayload, makeRequest } from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import {
  evaluateAccess,
  extractUserRoles,
  getEmailDomain,
  hasAccessRule,
  isEmailDomainAllowed,
  normalizeRoleEntry,
  resolveUserRoles,
} from './access.js'

const { payload: mockPayload } = createMockPayload()
const payload = mockPayload as unknown as Payload
const req = makeRequest({ payload })

const base = resolveOptions({ serverURL: 'http://localhost:3006' })

function options(access: NonNullable<Parameters<typeof resolveOptions>[0]>['access']) {
  return resolveOptions({ access, serverURL: 'http://localhost:3006' })
}

/** Access rules only run when the config has a rule — except in the dedicated tests. */
const open = options({ allowAllExistingUsers: true })

async function decide(args: {
  email?: string
  method?: Parameters<typeof evaluateAccess>[0]['method']
  options?: ReturnType<typeof resolveOptions>
  user: null | Record<string, unknown>
}) {
  return evaluateAccess({
    email: args.email ?? 'user@example.com',
    method: args.method ?? 'magic-link-request',
    options: args.options ?? open,
    payload,
    req,
    user: args.user,
  })
}

describe('extractUserRoles', () => {
  it('reads a single select value', () => {
    expect(extractUserRoles({ role: 'admin' }, 'role')).toEqual(['admin'])
  })

  it('reads hasMany select values', () => {
    expect(extractUserRoles({ role: ['admin', 'editor'] }, 'role')).toEqual(['admin', 'editor'])
  })

  it('drops empty and unexpected values', () => {
    expect(extractUserRoles(null, 'role')).toEqual([])
    expect(extractUserRoles({ role: '' }, 'role')).toEqual([])
    expect(extractUserRoles({ role: true }, 'role')).toEqual([])
  })

  it('supports a custom role field name', () => {
    expect(extractUserRoles({ permissions: 'owner' }, 'permissions')).toEqual(['owner'])
  })

  it('reads multiple role fields at once (select → relationship migrations)', () => {
    expect(extractUserRoles({ role: 'editor', roles: ['admin'] }, ['role', 'roles'])).toEqual([
      'editor',
      'admin',
    ])
  })

  it('reads relationship ids as strings', () => {
    // The pre-fix implementation returned [] for these, which locked every
    // relationship-role account out (and made `allowedRoles` silently useless).
    expect(extractUserRoles({ roles: ['66f0', 42] }, 'roles')).toEqual(['66f0', '42'])
  })

  it('reads populated relationship documents by their default keys and id', () => {
    const user = {
      roles: [
        { id: 'role-1', name: 'Administrator', slug: 'admin' },
        { id: 'role-2', name: 'Editor', slug: 'editor' },
      ],
    }

    // `roleDocumentKeys` defaults to ['slug', 'id'], and the id is always
    // matchable on top of it, so an allowlist can list either the role's slug or
    // the role document id.
    expect(extractUserRoles(user, 'roles')).toEqual(['admin', 'role-1', 'editor', 'role-2'])
  })

  it('reads the relationship keys an app configured', () => {
    const user = { roles: [{ id: 'role-1', name: 'Administrator', slug: 'admin' }] }

    // An app whose roles collection stores the name in `name` opts in, instead
    // of the plugin guessing a list of plausible field names.
    expect(extractUserRoles(user, 'roles', ['name'])).toEqual(['Administrator', 'role-1'])
    expect(extractUserRoles(user, 'roles', ['slug', 'name'])).toEqual([
      'admin',
      'Administrator',
      'role-1',
    ])
  })

  it('normalises single role entries', () => {
    expect(normalizeRoleEntry(' admin ')).toEqual(['admin'])
    expect(normalizeRoleEntry(7)).toEqual(['7'])
    expect(normalizeRoleEntry({ id: 9, title: 'Owner' })).toEqual(['9'])
    expect(normalizeRoleEntry({ id: 9, title: 'Owner' }, ['title'])).toEqual(['Owner', '9'])
    expect(normalizeRoleEntry(null)).toEqual([])
  })
})

describe('hasAccessRule', () => {
  it('is false without any rule and true for each kind of rule', () => {
    expect(hasAccessRule(open.access)).toBe(false)
    expect(hasAccessRule(options({ allowedRoles: ['admin'] }).access)).toBe(true)
    expect(hasAccessRule(options({ allowedDomains: ['example.com'] }).access)).toBe(true)
    expect(hasAccessRule(options({ isAllowed: () => true }).access)).toBe(true)
    // `allowAllExistingUsers` is an opt-out, not a rule.
    expect(hasAccessRule(options({ allowAllExistingUsers: true }).access)).toBe(false)
  })
})

describe('domain allowlist', () => {
  it('extracts the domain', () => {
    expect(getEmailDomain('User@Example.COM')).toBe('example.com')
    expect(getEmailDomain('broken')).toBe('')
  })

  it('accepts everything when no allowlist is configured', () => {
    expect(isEmailDomainAllowed('anyone@wherever.test', [])).toBe(true)
  })

  it('matches exactly, ignoring a leading @ and casing', () => {
    expect(isEmailDomainAllowed('a@example.com', ['@Example.com'])).toBe(true)
    expect(isEmailDomainAllowed('a@sub.example.com', ['example.com'])).toBe(false)
  })
})

describe('resolveUserRoles', () => {
  it('honours access.roleDocumentKeys through the resolved options', async () => {
    const opts = options({
      allowedRoles: ['Administrator'],
      roleDocumentKeys: ['name'],
      roleFields: ['roles'],
    })

    const roles = await resolveUserRoles({
      email: 'a@example.com',
      method: 'passkey-login',
      options: opts,
      payload,
      req,
      user: { id: 'u1', roles: [{ id: 'role-1', name: 'Administrator', slug: 'admin' }] },
    })

    expect(roles).toEqual(['Administrator', 'role-1'])
  })

  it('uses the configured resolver when present', async () => {
    const resolveRoles = vi.fn().mockResolvedValue(['admin'])
    const opts = options({ resolveRoles })

    const roles = await resolveUserRoles({
      email: 'a@example.com',
      method: 'passkey-login',
      options: opts,
      payload,
      req,
      user: { id: 'u1', roles: ['6670'] },
    })

    expect(roles).toEqual(['admin'])
    expect(resolveRoles).toHaveBeenCalledWith(
      expect.objectContaining({ email: 'a@example.com', method: 'passkey-login' }),
    )
  })

  it('fails closed when the resolver throws', async () => {
    const opts = options({
      resolveRoles: () => {
        throw new Error('database is down')
      },
    })

    const roles = await resolveUserRoles({
      email: 'a@example.com',
      method: 'passkey-login',
      options: opts,
      payload,
      req,
      user: { id: 'u1' },
    })

    expect(roles).toEqual([])
  })

  it('fails closed when the resolver returns something that is not an array', async () => {
    const opts = options({ resolveRoles: (() => undefined) as never })

    await expect(
      resolveUserRoles({
        email: 'a@example.com',
        method: 'passkey-login',
        options: opts,
        payload,
        req,
        user: { id: 'u1' },
      }),
    ).resolves.toEqual([])
  })
})

describe('evaluateAccess', () => {
  it('never grants access to a user that does not exist', async () => {
    const decision = await decide({ options: base, user: null })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('unknown-user')
  })

  it('denies by default when no rule is configured (secure default)', async () => {
    const decision = await decide({
      options: base,
      user: { email: 'user@example.com', role: 'admin' },
    })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('no-access-rule')
  })

  it('allows any existing user when allowAllExistingUsers is set explicitly', async () => {
    const decision = await decide({ user: { email: 'user@example.com', role: 'viewer' } })

    expect(decision.allowed).toBe(true)
  })

  it('denies a user whose role is not allowlisted', async () => {
    const decision = await decide({
      options: options({ allowedRoles: ['admin', 'editor'] }),
      user: { email: 'user@example.com', role: 'viewer' },
    })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('not-allowed-role')
  })

  it('allows a user with one of several roles', async () => {
    const decision = await decide({
      options: options({ allowedRoles: ['admin'] }),
      user: { email: 'user@example.com', role: ['editor', 'admin'] },
    })

    expect(decision.allowed).toBe(true)
  })

  it('matches a relationship role by its slug/name and by its id', async () => {
    const opts = options({ allowedRoles: ['admin'], roleFields: ['roles'] })
    const populated = {
      email: 'user@example.com',
      roles: [{ id: 'role-1', name: 'Administrator', slug: 'admin' }],
    }

    await expect(decide({ options: opts, user: populated })).resolves.toMatchObject({
      allowed: true,
    })

    await expect(
      decide({
        options: options({ allowedRoles: ['role-1'], roleFields: ['roles'] }),
        user: populated,
      }),
    ).resolves.toMatchObject({ allowed: true })

    // Bare ids (depth: 0 read) match an id allowlist too.
    await expect(
      decide({
        options: options({ allowedRoles: ['role-1'], roleFields: ['roles'] }),
        user: { email: 'user@example.com', roles: ['role-1'] },
      }),
    ).resolves.toMatchObject({ allowed: true })
  })

  it('denies a user whose relationship role is not allowlisted', async () => {
    const decision = await decide({
      options: options({ allowedRoles: ['admin'], roleFields: ['roles'] }),
      user: { email: 'user@example.com', roles: [{ id: 'role-2', slug: 'editor' }] },
    })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('not-allowed-role')
  })

  it('denies a user whose role field is missing while roles are required', async () => {
    const decision = await decide({
      options: options({ allowedRoles: ['admin'] }),
      user: { email: 'user@example.com' },
    })

    expect(decision.allowed).toBe(false)
  })

  it('denies a user outside the domain allowlist', async () => {
    const decision = await decide({
      email: 'user@other.test',
      options: options({ allowedDomains: ['example.com'] }),
      user: { email: 'user@other.test', role: 'admin' },
    })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('unknown-domain')
  })

  it('reads the role from a configured custom field', async () => {
    const decision = await decide({
      options: options({ allowedRoles: ['admin'], roleFields: ['accessLevel'] }),
      user: { accessLevel: 'admin', role: 'viewer' },
    })

    expect(decision.allowed).toBe(true)
  })

  it('enforces the async isAllowed callback and passes the rule context', async () => {
    const isAllowed = vi.fn().mockResolvedValue(false)
    const decision = await decide({
      method: 'passkey-login',
      options: options({ isAllowed }),
      user: { active: false, email: 'user@example.com' },
    })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('custom-rule')
    expect(isAllowed).toHaveBeenCalledWith(
      expect.objectContaining({
        email: 'user@example.com',
        method: 'passkey-login',
        payload,
        req,
      }),
    )
  })

  it('can be the only configured rule (satisfies the secure default)', async () => {
    const decision = await decide({
      options: options({ isAllowed: async ({ user }) => user?.active === true }),
      user: { active: true, email: 'user@example.com' },
    })

    expect(decision.allowed).toBe(true)
  })

  it('never lets isAllowed widen the built-in rules', async () => {
    const decision = await decide({
      options: options({ allowedRoles: ['admin'], isAllowed: () => true }),
      user: { email: 'user@example.com', role: 'viewer' },
    })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('not-allowed-role')
  })

  it('treats a throwing isAllowed as a denial', async () => {
    const decision = await decide({
      options: options({
        isAllowed: () => {
          throw new Error('rule exploded')
        },
      }),
      user: { email: 'user@example.com' },
    })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('custom-rule')
  })

  it('passes the application context to isAllowed', async () => {
    const isAllowed = vi.fn().mockResolvedValue(true)

    await evaluateAccess({
      context: 'backoffice',
      email: 'user@example.com',
      method: 'magic-link-request',
      options: options({ isAllowed }),
      payload,
      req,
      user: { email: 'user@example.com' },
    })

    expect(isAllowed).toHaveBeenCalledWith(expect.objectContaining({ context: 'backoffice' }))
  })
})
