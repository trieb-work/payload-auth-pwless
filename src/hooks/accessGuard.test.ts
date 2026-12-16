import type { PayloadRequest } from 'payload'

import { describe, expect, it, vi } from 'vitest'

import { createMockPayload, makeRequest } from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import { createBeforeLoginAccessGuard, detectAccessMethod, markLoginMethod } from './accessGuard.js'

function guardArgs(args: {
  context?: Record<string, unknown>
  email?: null | string
  payload: ReturnType<typeof createMockPayload>['payload']
  url?: string
  user: null | Record<string, unknown>
}) {
  const req = makeRequest({
    payload: args.payload,
    url: args.url ?? 'http://localhost:3000/api/users/login',
  }) as { context?: Record<string, unknown>; path?: string } & PayloadRequest

  req.path = new URL(req.url!).pathname
  ;(req as { t?: (key: string) => string }).t = (key: string) => key
  req.context = args.context ?? {}

  return {
    collection: { slug: 'users' } as never,
    context: req.context,
    req,
    user: args.user as never,
  }
}

/** One stored user, optionally with roles as the database would return them. */
function harness(stored: Record<string, unknown>) {
  const { payload, store } = createMockPayload()
  store.users.push({ id: 'user-1', email: 'a@example.com', ...stored })
  return payload
}

describe('detectAccessMethod', () => {
  it('prefers the method the plugin tagged on the request context', () => {
    const { payload } = createMockPayload()
    const req = makeRequest({ payload })
    req.context = {}

    markLoginMethod(req, 'magic-link-verify')

    expect(detectAccessMethod(req, req.context as Record<string, unknown>)).toBe(
      'magic-link-verify',
    )
    // OAuth flows run on their own path; the tag still wins.
    expect(
      detectAccessMethod(
        { ...req, path: '/api/auth/oauth/google/callback' } as unknown as PayloadRequest,
        req.context as Record<string, unknown>,
      ),
    ).toBe('magic-link-verify')
  })

  it('falls back to the Payload path for the flows the plugin does not own', () => {
    expect(detectAccessMethod({ path: '/api/users/login' } as never)).toBe('password-login')
    expect(detectAccessMethod({ path: '/api/users/forgot-password' } as never)).toBe(
      'password-reset',
    )
    expect(detectAccessMethod({ path: '/api/users/reset-password' } as never)).toBe(
      'password-reset',
    )
    expect(detectAccessMethod({ path: '/api/users/refresh-token' } as never)).toBe('refresh')
    expect(detectAccessMethod({ path: '/api/auth/refresh' } as never)).toBe('unknown')
  })
})

describe('createBeforeLoginAccessGuard', () => {
  const adminOptions = resolveOptions({
    access: { allowedRoles: ['admin'] },
    serverURL: 'https://example.com',
  })

  it('allows a user whose role is allowlisted', async () => {
    const payload = harness({ role: 'admin' })
    const guard = createBeforeLoginAccessGuard(adminOptions)

    await expect(
      guard(guardArgs({ payload, user: { id: 'user-1', email: 'a@example.com', role: 'admin' } })),
    ).resolves.toMatchObject({ id: 'user-1' })
  })

  it('blocks a user whose role is not allowlisted', async () => {
    // This is the door Payload's own password login and password reset use:
    // without the guard an excluded `viewer` could set a password and get a
    // full admin session even though magic link and passkey login are denied.
    const payload = harness({ role: 'viewer' })
    const guard = createBeforeLoginAccessGuard(adminOptions)

    await expect(
      guard(guardArgs({ payload, user: { id: 'user-1', email: 'a@example.com', role: 'viewer' } })),
    ).rejects.toThrow()
  })

  it('re-reads the user with depth 1 so relationship roles are populated', async () => {
    // Payload's login operation hands the hook a document with raw relationship
    // ids; without the hydration step every relationship-role admin was locked
    // out. The hook user here deliberately carries no role at all.
    const payload = harness({
      roles: [{ id: 'role-1', name: 'Administrator', slug: 'admin' }],
    })
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({
        access: { allowedRoles: ['admin'], roleFields: ['roles'] },
        serverURL: 'https://example.com',
      }),
    )

    await expect(
      guard(guardArgs({ payload, user: { id: 'user-1', email: 'a@example.com' } })),
    ).resolves.toMatchObject({ id: 'user-1' })
  })

  it('blocks a relationship role that is not allowlisted', async () => {
    const payload = harness({ roles: [{ id: 'role-2', name: 'Editor', slug: 'editor' }] })
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({
        access: { allowedRoles: ['admin'], roleFields: ['roles'] },
        serverURL: 'https://example.com',
      }),
    )

    await expect(
      guard(guardArgs({ payload, user: { id: 'user-1', email: 'a@example.com' } })),
    ).rejects.toThrow()
  })

  it('blocks a user outside the domain allowlist', async () => {
    const payload = harness({ role: 'admin' })
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({
        access: { allowedDomains: ['example.com'] },
        serverURL: 'https://example.com',
      }),
    )

    await expect(
      guard(
        guardArgs({
          payload,
          user: { id: 'user-1', email: 'someone@other.test', role: 'admin' },
        }),
      ),
    ).rejects.toThrow()
  })

  it('denies every login while no access rule is configured (secure default)', async () => {
    const payload = harness({ role: 'admin' })
    const guard = createBeforeLoginAccessGuard(resolveOptions({ serverURL: 'https://example.com' }))

    await expect(
      guard(guardArgs({ payload, user: { id: 'user-1', email: 'anyone@wherever.test' } })),
    ).rejects.toThrow()
  })

  it('allows every existing user when allowAllExistingUsers is set', async () => {
    const payload = harness({})
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({ access: { allowAllExistingUsers: true }, serverURL: 'https://example.com' }),
    )

    await expect(
      guard(
        guardArgs({
          payload,
          user: { id: 'user-1', email: 'anyone@anywhere.test', role: 'viewer' },
        }),
      ),
    ).resolves.toBeDefined()
  })

  it('enforces the isAllowed callback on Payload’s own password login', async () => {
    const payload = harness({ active: false })
    const isAllowed = vi.fn(async ({ user }: { user: null | Record<string, unknown> }) => {
      return user?.active === true
    })
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({ access: { isAllowed }, serverURL: 'https://example.com' }),
    )

    await expect(
      guard(guardArgs({ payload, user: { id: 'user-1', email: 'a@example.com' } })),
    ).rejects.toThrow()

    expect(isAllowed).toHaveBeenCalledWith(
      expect.objectContaining({ email: 'a@example.com', method: 'password-login' }),
    )
  })

  it('reads the role from a custom field name', async () => {
    const payload = harness({ accessLevel: 'admin' })
    const guard = createBeforeLoginAccessGuard(
      resolveOptions({
        access: { allowedRoles: ['admin'], roleFields: ['accessLevel'] },
        serverURL: 'https://example.com',
      }),
    )

    const args = guardArgs({ payload, user: { id: 'user-1', email: 'a@example.com' } })

    await expect(guard(args)).resolves.toBeDefined()
  })

  it('does not touch a login without a user document', async () => {
    const guard = createBeforeLoginAccessGuard(adminOptions)

    const args = guardArgs({ email: null, payload: createMockPayload().payload, user: null })

    await expect(guard(args)).resolves.toBeNull()
  })

  it('falls back to the hook document when hydration fails', async () => {
    const { payload } = createMockPayload()
    ;(payload as unknown as { findByID: unknown }).findByID = async () => {
      throw new Error('read blocked')
    }

    const guard = createBeforeLoginAccessGuard(adminOptions)

    await expect(
      guard(guardArgs({ payload, user: { id: 'user-1', email: 'a@example.com', role: 'admin' } })),
    ).resolves.toMatchObject({ id: 'user-1' })
  })
})
