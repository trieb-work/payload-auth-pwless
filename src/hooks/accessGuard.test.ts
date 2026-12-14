import { describe, expect, it, vi } from 'vitest'

import { resolveOptions } from '../types'
import { createBeforeLoginAccessGuard } from './accessGuard'

interface GuardArgs {
  collection: { slug: string }
  req: { payload: { logger: Record<string, unknown> }; t: (key: string) => string }
  user: null | Record<string, unknown>
}

function makeArgs(email: string, role?: string): GuardArgs {
  const logger = { error: vi.fn(), info: vi.fn(), warn: vi.fn() }

  return {
    collection: { slug: 'users' },
    req: { payload: { logger }, t: (key: string) => key },
    user: { id: 'user-1', email, ...(role ? { role } : {}) },
  }
}

describe('createBeforeLoginAccessGuard', () => {
  it('allows a user whose role is allowlisted', () => {
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({ access: { allowedRoles: ['admin'] }, serverURL: 'https://example.com' }),
    )

    const user = { id: 'user-1', email: 'a@example.com', role: 'admin' }

    expect(guard(makeArgs('a@example.com', 'admin') as never)).toEqual(user)
  })

  it('blocks a user whose role is not allowlisted', () => {
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({ access: { allowedRoles: ['admin'] }, serverURL: 'https://example.com' }),
    )

    // This is the door Payload's own password login and password reset use:
    // without the guard an excluded `viewer` could set a password and get a
    // full admin session even though magic link and passkey login are denied.
    expect(() => guard(makeArgs('viewer@example.com', 'viewer') as never)).toThrow()
  })

  it('blocks a user outside the domain allowlist', () => {
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({
        access: { allowedDomains: ['example.com'] },
        serverURL: 'https://example.com',
      }),
    )

    expect(() => guard(makeArgs('someone@other.test', 'admin') as never)).toThrow()
  })

  it('allows every existing user when no allowlist is configured', () => {
    const guard = createBeforeLoginAccessGuard(resolveOptions({ serverURL: 'https://example.com' }))

    expect(() => guard(makeArgs('anyone@anywhere.test', 'viewer') as never)).not.toThrow()
  })

  it('reads the role from a custom field name', () => {
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({
        access: { allowedRoles: ['admin'], roleField: 'accessLevel' },
        serverURL: 'https://example.com',
      }),
    )

    const args = makeArgs('a@example.com')
    ;(args.user as Record<string, unknown>).accessLevel = 'admin'

    expect(() => guard(args as never)).not.toThrow()
  })

  it('does not touch a login without a user document', () => {
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({ access: { allowedRoles: ['admin'] }, serverURL: 'https://example.com' }),
    )

    const args = makeArgs('', undefined)
    args.user = null

    expect(guard(args as never)).toBeNull()
  })
})
