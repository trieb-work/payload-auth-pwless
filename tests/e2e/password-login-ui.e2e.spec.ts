import { expect, type Page, test } from '@playwright/test'

/**
 * `passwordLogin.enabled` is off in the dev app, so Payload's email + password
 * form, its "Forgot password?" link and the forgot-password page would only lead
 * to `403` responses. The plugin removes them from the admin UI.
 */
test('the admin login view does not show the dead password form', async ({ page }) => {
  await page.goto('/admin/login')

  // The plugin's own passwordless entry is there ...
  await expect(page.getByRole('textbox').first()).toBeVisible()

  // ... Payload's password form and its forgot-password link are not.
  await expect(page.locator('.login__form')).toBeHidden()
  await expect(page.locator('input[type="password"]')).toBeHidden()
  await expect(page.locator('a[href$="/admin/forgot"]')).toBeHidden()
})

test('the forgot-password page explains that password login is disabled', async ({ page }) => {
  await page.goto('/admin/forgot')

  // Language independent: a heading and a way back, but no form to submit.
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  await expect(page.locator('form, input')).toHaveCount(0)
  await expect(page.locator('a[href$="/admin/login"]')).toBeVisible()
})

// Regression: Payload's `t()` only splits keys on ':', so a plugin key written
// with a '.' below the namespace came back as the raw key and the whole plugin UI
// rendered `payloadAuthPlugin:…` instead of text.
const rendered = {
  // The plugin's magic-link form, or the notice that replaces the forgot view.
  '/admin/forgot': (page: Page) => page.getByRole('heading', { level: 1 }),
  '/admin/login': (page: Page) => page.getByRole('textbox').first(),
}

for (const [path, anchor] of Object.entries(rendered)) {
  test(`${path} renders translated plugin copy, not raw translation keys`, async ({ page }) => {
    await page.goto(path)
    await expect(anchor(page)).toBeVisible()

    await expect(page.locator('body')).not.toContainText('payloadAuthPlugin:')
  })
}
