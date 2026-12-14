import { describe, expect, it } from 'vitest'

import { resolveOptions } from '../types'
import { evaluateAccess, extractUserRoles, getEmailDomain, isEmailDomainAllowed } from './access'

const base = resolveOptions({ serverURL: 'http://localhost:3006' })

function options(access: NonNullable<Parameters<typeof resolveOptions>[0]>['access']) {
  return resolveOptions({ access, serverURL: 'http://localhost:3006' })
}

describe('extractUserRoles', () => {
  it('reads a single select value', () => {
    expect(extractUserRoles({ role: 'admin' }, 'role')).toEqual(['admin'])
  })

  it('reads hasMany select values', () => {
    expect(extractUserRoles({ role: ['admin', 'editor'] }, 'role')).toEqual(['admin', 'editor'])
  })

  it('returns an empty list for missing or unexpected values', () => {
    expect(extractUserRoles(null, 'role')).toEqual([])
    expect(extractUserRoles({ role: 42 }, 'role')).toEqual([])
  })

  it('supports a custom role field name', () => {
    expect(extractUserRoles({ permissions: 'owner' }, 'permissions')).toEqual(['owner'])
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

describe('evaluateAccess', () => {
  it('never grants access to a user that does not exist', () => {
    const decision = evaluateAccess({ email: 'ghost@example.com', options: base, user: null })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('unknown-user')
  })

  it('allows any existing user when no allowlist is configured', () => {
    const decision = evaluateAccess({
      email: 'user@example.com',
      options: base,
      user: { email: 'user@example.com', role: 'viewer' },
    })

    expect(decision.allowed).toBe(true)
  })

  it('denies a user whose role is not allowlisted', () => {
    const decision = evaluateAccess({
      email: 'user@example.com',
      options: options({ allowedRoles: ['admin', 'editor'] }),
      user: { email: 'user@example.com', role: 'viewer' },
    })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('not-allowed-role')
  })

  it('allows a user with one of several roles', () => {
    const decision = evaluateAccess({
      email: 'user@example.com',
      options: options({ allowedRoles: ['admin'] }),
      user: { email: 'user@example.com', role: ['editor', 'admin'] },
    })

    expect(decision.allowed).toBe(true)
  })

  it('denies a user whose role field is missing while roles are required', () => {
    const decision = evaluateAccess({
      email: 'user@example.com',
      options: options({ allowedRoles: ['admin'] }),
      user: { email: 'user@example.com' },
    })

    expect(decision.allowed).toBe(false)
  })

  it('denies a user outside the domain allowlist', () => {
    const decision = evaluateAccess({
      email: 'user@other.test',
      options: options({ allowedDomains: ['example.com'] }),
      user: { email: 'user@other.test', role: 'admin' },
    })

    expect(decision.allowed).toBe(false)
    expect(decision.reason).toBe('unknown-domain')
  })

  it('reads the role from a configured custom field', () => {
    const decision = evaluateAccess({
      email: 'user@example.com',
      options: options({ allowedRoles: ['admin'], roleField: 'accessLevel' }),
      user: { accessLevel: 'admin', role: 'viewer' },
    })

    expect(decision.allowed).toBe(true)
  })
})
