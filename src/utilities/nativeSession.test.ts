import { jwtVerify } from 'jose'
import { describe, expect, it, vi } from 'vitest'

import {
  createMockPayload,
  makeRequest,
  type MockPayload,
} from '../../tests/helpers/mockPayload.js'
import {
  issuePayloadSession,
  revokeAllPayloadSessions,
  revokePayloadSession,
} from './nativeSession.js'

const USER_ID = 'user-1'

function setup(usersAuth: Record<string, unknown> = {}) {
  const { payload, store } = createMockPayload({ usersAuth })
  store.users.push({ id: USER_ID, email: 'member@example.com', role: 'admin' })

  const req = makeRequest({ body: {}, payload })

  return { payload, req, store }
}

async function issue(
  payload: MockPayload,
  req: ReturnType<typeof makeRequest>,
  usersSlug = 'users',
) {
  return issuePayloadSession({
    payload: payload as never,
    req: req as never,
    userId: USER_ID,
    usersSlug,
  })
}

describe('issuePayloadSession (email verification)', () => {
  // Payload stores the flag as the hidden `_verified` field and its own login
  // reads it from the raw `db.findOne` document (`user._verified === false`).
  it('refuses an unverified user when the collection requires verification', async () => {
    const { payload, req, store } = setup({ verify: true })
    store.users[0]._verified = false

    await expect(issue(payload, req)).rejects.toThrow('User email is not verified')
    expect(store.users[0].sessions).toBeUndefined()
  })

  it('accepts a verified user, and ignores the flag when verification is off', async () => {
    const verified = setup({ verify: true })
    verified.store.users[0]._verified = true
    await expect(issue(verified.payload, verified.req)).resolves.toBeDefined()

    const notRequired = setup()
    notRequired.store.users[0]._verified = false
    await expect(issue(notRequired.payload, notRequired.req)).resolves.toBeDefined()
  })
})

describe('issuePayloadSession', () => {
  it('signs the token with payload.secret, exactly like a native login', async () => {
    const { payload, req } = setup()

    const session = await issue(payload, req)

    const { payload: claims } = await jwtVerify(
      session.token,
      new TextEncoder().encode(String(payload.secret)),
    )

    expect(claims.id).toBe(USER_ID)
    expect(claims.collection).toBe('users')
    expect(claims.email).toBe('member@example.com')
    expect(typeof claims.sid).toBe('string')
    expect(claims.exp! - claims.iat!).toBe(7200)
  })

  it('cannot be verified with the raw app secret (secret derivation parity)', async () => {
    const { payload, req } = setup()

    const session = await issue(payload, req)

    await expect(
      jwtVerify(session.token, new TextEncoder().encode('raw-app-secret')),
    ).rejects.toThrow()
  })

  it('adds the session to the user sessions array with the JWT lifetime', async () => {
    const { payload, req, store } = setup({ tokenExpiration: 3600 })

    const session = await issue(payload, req)
    const sessions = store.users[0].sessions as { expiresAt: string; id: string }[]

    expect(sessions).toHaveLength(1)

    const { payload: claims } = await jwtVerify(
      session.token,
      new TextEncoder().encode(String(payload.secret)),
    )

    expect(sessions[0].id).toBe(claims.sid)

    const lifetimeMs = new Date(sessions[0].expiresAt).getTime() - Date.now()
    expect(lifetimeMs).toBeGreaterThan(3_500_000)
    expect(lifetimeMs).toBeLessThanOrEqual(3_600_000)
  })

  it('sets a Payload-shaped payload-token cookie', async () => {
    const { payload, req } = setup({ tokenExpiration: 7200 })

    const session = await issue(payload, req)

    // Exactly what Payload's own login sets: `Expires` derived from
    // tokenExpiration, Path=/, HttpOnly, SameSite from the collection config.
    expect(session.cookie).toContain('payload-token=')
    expect(session.cookie).toContain('HttpOnly=true')
    expect(session.cookie).toContain('Path=/')
    expect(session.cookie).toContain('SameSite=Lax')
    expect(session.cookie).toContain('Expires=')

    const expiresAt = new Date(session.cookie.match(/Expires=([^;]+)/)![1]).getTime()
    const hoursAhead = (expiresAt - Date.now()) / 3_600_000
    expect(hoursAhead).toBeGreaterThan(1.9)
    expect(hoursAhead).toBeLessThanOrEqual(2)

    // http://localhost must not produce a Secure cookie (CI/e2e would break).
    expect(session.cookie).not.toContain('Secure=true')
  })

  it('marks the cookie Secure when the collection requires it', async () => {
    const { payload, req } = setup({ cookies: { sameSite: 'Lax', secure: true } })

    const session = await issue(payload, req)

    expect(session.cookie).toContain('Secure=true')
  })

  it('fails loudly when the target collection is not an auth collection', async () => {
    const { payload, req } = setup()

    await expect(issue(payload, req, 'posts')).rejects.toThrow(
      'Collection "posts" is not configured for authentication',
    )
  })

  it('fails when the user does not exist', async () => {
    const { payload, store } = setup()
    store.users = []

    await expect(issue(payload, makeRequest({ payload }))).rejects.toThrow('User not found')
  })
})

describe('session revocation', () => {
  it('removes only the current session from the sessions array', async () => {
    const { payload, req, store } = setup()

    const session = await issue(payload, req)
    const sessions = store.users[0].sessions as { id: string }[]

    await revokePayloadSession({
      payload: payload as never,
      req: req as never,
      sid: sessions[0].id,
      user: { id: USER_ID, email: 'member@example.com', sessions } as never,
      usersSlug: 'users',
    })

    expect(store.users[0].sessions).toEqual([])
    expect(session.token.length).toBeGreaterThan(0)
  })

  it('signs out every device at once', async () => {
    const { payload, req, store } = setup()

    await issue(payload, req)
    await issue(payload, req)

    expect(store.users[0].sessions).toHaveLength(2)

    await revokeAllPayloadSessions({
      payload: payload as never,
      req: req as never,
      userId: USER_ID,
      usersSlug: 'users',
    })

    expect(store.users[0].sessions).toEqual([])
  })
})

describe('password-failure lockout does not block passwordless logins', () => {
  /** Locks the stored user the way five failed password logins would. */
  function lockUser(store: ReturnType<typeof setup>['store']) {
    store.users[0].lockUntil = new Date(Date.now() + 10 * 60 * 1000).toISOString()
    store.users[0].loginAttempts = 5
  }

  it('issues a session although the account is locked, and clears the lock', async () => {
    // Payload's lock exists to stop password guessing. Blocking passkey and
    // magic link logins with it would let an attacker lock a known admin out of
    // every login path with five wrong passwords.
    const { payload, req, store } = setup()
    lockUser(store)

    const session = await issue(payload, req)

    expect(session.token.length).toBeGreaterThan(0)
    expect(store.users[0].loginAttempts).toBe(0)
    expect(store.users[0].lockUntil ?? null).toBeNull()
  })

  it('can be made to honour the lock again (opt-in)', async () => {
    const { payload, req, store } = setup()
    lockUser(store)

    await expect(
      issuePayloadSession({
        payload: payload as never,
        req: req as never,
        respectLockout: true,
        userId: USER_ID,
        usersSlug: 'users',
      }),
    ).rejects.toThrow()
  })

  it('tags the request context with the login method for the access guard', async () => {
    const { payload, req } = setup()

    const session = await issuePayloadSession({
      loginMethod: 'passkey-login',
      payload: payload as never,
      req: req as never,
      userId: USER_ID,
      usersSlug: 'users',
    })

    expect(session.token.length).toBeGreaterThan(0)
    expect((req as unknown as { context?: Record<string, unknown> }).context).toMatchObject({
      pwlessAuthMethod: 'passkey-login',
    })
  })
})

describe('a login the beforeLogin guards deny', () => {
  function denyAllLogins(payload: MockPayload) {
    const config = payload.collections.users.config as { hooks?: Record<string, unknown[]> }

    config.hooks = {
      beforeLogin: [
        async () => {
          throw new Error('denied by the access rules')
        },
      ],
    }
  }

  it('leaves no session behind', async () => {
    const { payload, req, store } = setup()
    denyAllLogins(payload)

    await expect(issue(payload, req)).rejects.toThrow('denied by the access rules')

    expect(store.users[0].sessions ?? []).toEqual([])
  })

  it('does not reset the failed-attempt counter or the lock of a denied account', async () => {
    // A denied account must not be able to clear its own lockout by merely
    // attempting a passwordless login.
    const { payload, req, store } = setup()
    store.users[0].loginAttempts = 4
    store.users[0].lockUntil = new Date(Date.now() + 600_000).toISOString()
    denyAllLogins(payload)

    await expect(issue(payload, req)).rejects.toThrow()

    expect(store.users[0].loginAttempts).toBe(4)
    expect(store.users[0].lockUntil).not.toBeNull()
  })
})

describe('revokeAllPayloadSessions without a request', () => {
  it('writes outside of any transaction (no req is passed to the adapter)', async () => {
    const { payload, req, store } = setup()
    await issue(payload, req)
    const updateOne = vi.spyOn(payload.db, 'updateOne')

    await revokeAllPayloadSessions({
      payload: payload as never,
      userId: USER_ID,
      usersSlug: 'users',
    })

    expect(store.users[0].sessions).toEqual([])
    expect(updateOne.mock.calls[0][0].req).toBeUndefined()
  })
})
