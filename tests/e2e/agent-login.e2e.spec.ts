import { expect, test } from '@playwright/test'

/**
 * Smoke test for the full auth stack against a real Next.js server + Mongo
 * instance.
 *
 * It proves the two things that were broken in v0.2.0 end to end in a browser:
 * 1. the session cookie set by a passwordless login is a *Payload-native*
 *    session (same cookie name/attributes, accepted by Payload's own auth)
 *    rather than a token signed with the wrong secret, and
 * 2. logout through the plugin's endpoint actually revokes that session.
 *
 * The dev-only agent-login endpoint is used instead of the UI form so the test
 * does not depend on a captured email or on a real authenticator.
 */
test('agent-login establishes a native Payload session', async ({ context, page }) => {
  const response = await page.goto(
    '/api/auth/agent-login?secret=dev-agent-login-secret&returnUrl=/admin',
  )
  expect(response?.ok()).toBe(true)

  const cookies = await context.cookies()
  const sessionCookie = cookies.find((cookie) => cookie.name === 'payload-token')

  expect(sessionCookie).toBeTruthy()
  expect(sessionCookie?.httpOnly).toBe(true)
  expect(sessionCookie?.path).toBe('/')

  // The v0.2.0 long-lived refresh cookie is gone: the session lives in the
  // native payload-token cookie and the user's sessions array.
  expect(cookies.find((cookie) => cookie.name === 'refresh-token')).toBeFalsy()

  // Payload's own auth accepts the cookie — this is the check that failed while
  // the plugin signed with the raw PAYLOAD_SECRET.
  const me = await page.request.get('/api/users/me')
  expect(me.status()).toBe(200)
  expect((await me.json()).user?.email).toBe('agent@localhost.dev')

  const hasCredentials = await page.request.post('/api/auth/webauthn/has-credentials')
  expect(hasCredentials.status()).toBe(200)
})

test('logout revokes the session', async ({ context, page }) => {
  await page.goto('/api/auth/agent-login?secret=dev-agent-login-secret&returnUrl=/admin')

  const me = await page.request.get('/api/users/me')
  expect((await me.json()).user).toBeTruthy()

  const logout = await page.request.post('/api/auth/logout')
  expect(logout.status()).toBe(200)

  const afterLogout = await page.request.get('/api/users/me')
  expect((await afterLogout.json()).user).toBeNull()

  const cookies = await context.cookies()
  expect(cookies.find((cookie) => cookie.name === 'payload-token')?.value ?? '').toBe('')
})

test('agent-login is rejected with the wrong secret', async ({ page }) => {
  const response = await page.goto('/api/auth/agent-login?secret=wrong-secret')
  expect(response?.status()).toBe(403)
})

test('the admin login screen offers the magic link form and passkey login', async ({ page }) => {
  await page.goto('/admin/login')

  await expect(page.getByTestId('admin-login-form')).toBeVisible()
  await expect(page.getByTestId('admin-login-email')).toBeVisible()
  await expect(page.getByTestId('admin-login-submit')).toBeVisible()
  await expect(page.getByTestId('admin-passkey-login')).toBeVisible()
})
