import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

import { pluginTranslations } from '../i18n/translations.js'
import { AdminLoginButtons } from './AdminLoginButtons.js'

vi.mock('./shared/usePluginT.js', () => ({
  usePluginT: () => (key: string) =>
    key === 'payloadAuthPlugin:oauth.signInWithMicrosoft' ?
      pluginTranslations.en.payloadAuthPlugin.oauth.signInWithMicrosoft
    : key,
}))

function render(props: Parameters<typeof AdminLoginButtons>[0]) {
  return renderToStaticMarkup(createElement(AdminLoginButtons, props))
}

describe('AdminLoginButtons Microsoft button', () => {
  it('renders the official four-square logo and label, linking to the initiate endpoint', () => {
    const html = render({ context: 'app', oauthProviders: ['microsoft'], showPasskey: false })

    expect(html).toContain('data-testid="admin-oauth-microsoft"')
    expect(html).toContain('href="/api/auth/oauth/microsoft?')
    expect(html).toContain('Sign in with Microsoft')
    for (const color of ['#f25022', '#00a4ef', '#7fba00', '#ffb900']) {
      expect(html).toContain(color)
    }
  })

  it('renders no Microsoft button unless the provider is passed', () => {
    const html = render({ oauthProviders: ['google'], showPasskey: false })

    expect(html).not.toContain('admin-oauth-microsoft')
    expect(html).not.toContain('microsoft-logo')
    expect(html).toContain('admin-oauth-google')
  })

  it('has German and English labels', () => {
    expect(pluginTranslations.de.payloadAuthPlugin.oauth.signInWithMicrosoft).toBe(
      'Mit Microsoft anmelden',
    )
    expect(pluginTranslations.en.payloadAuthPlugin.oauth.signInWithMicrosoft).toBe(
      'Sign in with Microsoft',
    )
  })
})
