import { describe, expect, it } from 'vitest'

import { resolveOptions } from '../types'
import {
  buildMagicLinkEmail,
  buildPasskeyAddedEmail,
  resolveEmailBranding,
  resolveEmailConfig,
  resolveEmailFrom,
} from './emailTemplates'

const base = resolveOptions({
  email: {
    branding: {
      footerText: 'Impressum: example.com/impressum',
      logoUrl: 'https://cdn.example.com/logo.png',
      primaryColor: '#0f62fe',
      productName: 'Example GmbH',
    },
  },
  rpName: 'Example GmbH',
  serverURL: 'https://example.com',
})

describe('resolveEmailConfig', () => {
  it('lets a context override the global email config', () => {
    const options = resolveOptions({
      contexts: { backoffice: { email: { subject: 'Back office login' } } },
      email: { subject: 'Global subject' },
      serverURL: 'https://example.com',
    })

    expect(resolveEmailConfig(options, 'backoffice').subject).toBe('Back office login')
    expect(resolveEmailConfig(options, 'other').subject).toBe('Global subject')
    expect(resolveEmailConfig(options).notifyOnPasskeyAdded).toBe(true)
  })

  it('resolves the from address from options, then the environment', () => {
    expect(resolveEmailFrom({ from: 'Login <login@example.com>' })).toBe(
      'Login <login@example.com>',
    )
    expect(resolveEmailFrom({})).toContain('@')
  })
})

describe('resolveEmailBranding', () => {
  it('defaults the product name to the relying party name and the color to blue', () => {
    const branding = resolveEmailBranding({}, 'en', 'Example GmbH')

    expect(branding.productName).toBe('Example GmbH')
    expect(branding.primaryColor).toBe('#2563eb')
    expect(branding.locale).toBe('en')
  })

  it('lets an explicit locale win over the request language', () => {
    const branding = resolveEmailBranding({ branding: { locale: 'de' } }, 'en', 'Example')

    expect(branding.locale).toBe('de')
  })
})

describe('buildMagicLinkEmail', () => {
  it('renders German copy with branding, inline CSS and a plain-text alternative', async () => {
    const email = await buildMagicLinkEmail(base, {
      email: 'sabine@example.com',
      language: 'de',
      recipientName: 'Sabine',
      url: 'https://example.com/admin/login?token=abc',
    })

    expect(email.subject).toContain('Example GmbH')
    expect(email.html).toContain('Hallo Sabine,')
    expect(email.html).toContain('https://cdn.example.com/logo.png')
    expect(email.html).toContain('#0f62fe')
    expect(email.html).toContain('Impressum: example.com/impressum')
    expect(email.html).toContain('https://example.com/admin/login?token=abc')
    expect(email.html).toContain('inline-block;padding:14px 32px')
    expect(email.html).toContain('@media only screen and (max-width:600px)')
    expect(email.html).toContain('lang="de"')

    // Plain-text alternative.
    expect(email.text).toContain('Hallo Sabine,')
    expect(email.text).toContain('https://example.com/admin/login?token=abc')
    expect(email.text).not.toContain('<a href')
  })

  it('renders English copy and escapes user-controlled values', async () => {
    const email = await buildMagicLinkEmail(base, {
      email: 'jane@example.com',
      language: 'en',
      recipientName: '<script>alert(1)</script>',
      url: 'https://example.com/admin/login?token=abc&x="1"',
    })

    expect(email.html).toContain('Hi &lt;script&gt;')
    expect(email.html).not.toContain('<script>alert(1)</script>')
    expect(email.html).toContain('&amp;x=&quot;1&quot;')
    expect(email.text).toContain('Your sign-in link')
  })

  it('uses a custom buildEmailHTML when provided', async () => {
    const options = resolveOptions({
      email: {
        buildEmailHTML: async ({ url }) => `<p>custom:${url}</p>`,
        subject: 'Custom subject',
      },
      serverURL: 'https://example.com',
    })

    const email = await buildMagicLinkEmail(options, {
      email: 'a@example.com',
      language: 'en',
      url: 'https://example.com/x',
    })

    expect(email.html).toBe('<p>custom:https://example.com/x</p>')
    expect(email.subject).toBe('Custom subject')
  })
})

describe('email text overrides', () => {
  it('replaces single texts per language and keeps the rest', async () => {
    const options = resolveOptions({
      email: {
        messages: { de: { note: 'Eigener Hinweis.', subject: 'Eigener Betreff' } },
      },
      rpName: 'Example GmbH',
      serverURL: 'https://example.com',
    })

    const email = await buildMagicLinkEmail(options, {
      email: 'a@example.com',
      language: 'de',
      url: 'https://example.com/x',
    })

    expect(email.subject).toBe('Eigener Betreff')
    expect(email.text).toContain('Eigener Hinweis.')
    // Untouched keys keep the built-in German copy.
    expect(email.html).toContain('Jetzt anmelden')
  })

  it('adds a language the plugin does not ship, elsewhere falling back to English', async () => {
    const options = resolveOptions({
      email: { messages: { fr: { subject: 'Votre lien de connexion' } } },
      rpName: 'Example GmbH',
      serverURL: 'https://example.com',
    })

    const email = await buildMagicLinkEmail(options, {
      email: 'a@example.com',
      language: 'fr',
      url: 'https://example.com/x',
    })

    expect(email.subject).toBe('Votre lien de connexion')
    // The built-in English copy is the fallback for the keys the app did not
    // translate, so an added language never renders raw keys or empty text.
    expect(email.html).toContain('Sign in now')
    expect(email.html).toContain('lang="fr"')
  })

  it('lets a region-specific entry win over the language entry', async () => {
    const options = resolveOptions({
      email: { messages: { de: { title: 'Anmeldung' }, 'de-AT': { title: 'Anmeldung AT' } } },
      rpName: 'Example GmbH',
      serverURL: 'https://example.com',
    })

    const email = await buildMagicLinkEmail(options, {
      email: 'a@example.com',
      language: 'de-AT',
      url: 'https://example.com/x',
    })

    expect(email.html).toContain('Anmeldung AT')
  })

  it('calls translate for every text with the built-in default and the variables', async () => {
    const seen: string[] = []
    const options = resolveOptions({
      email: {
        messages: { de: { title: 'Anmeldung' } },
        translate: ({ defaultText, key, language, template, variables }) => {
          seen.push(`${template}:${language}:${key}:${defaultText}:${variables.productName}`)

          return key === 'title' ? `${defaultText}!` : undefined
        },
      },
      rpName: 'Example GmbH',
      serverURL: 'https://example.com',
    })

    const email = await buildMagicLinkEmail(options, {
      email: 'a@example.com',
      language: 'de',
      url: 'https://example.com/x',
    })

    expect(email.html).toContain('Anmeldung!')
    // `translate` runs after `messages`, so it sees the app's own text.
    expect(seen).toContain('magicLink:de:title:Anmeldung:Example GmbH')
  })

  it('applies a per-context override on top of the global one', () => {
    const options = resolveOptions({
      contexts: { backoffice: { email: { messages: { en: { title: 'Back office' } } } } },
      email: { messages: { en: { subject: 'Global subject' } } },
      serverURL: 'https://example.com',
    })

    const email = buildPasskeyAddedEmail(options, {
      context: 'backoffice',
      deviceName: 'iPhone',
      language: 'en',
    })

    expect(email.html).toContain('Back office')
    expect(email.subject).toBe('Global subject')
  })
})

describe('buildPasskeyAddedEmail', () => {
  it('names the device and warns in German', () => {
    const email = buildPasskeyAddedEmail(base, { deviceName: 'iPhone', language: 'de' })

    expect(email.subject).toContain('Neuer Passkey')
    expect(email.html).toContain('iPhone')
    expect(email.html).toContain('Sie waren das nicht?')
    expect(email.text).toContain('iPhone')
  })

  it('has no call-to-action button', () => {
    const email = buildPasskeyAddedEmail(base, { deviceName: 'Mac', language: 'en' })

    expect(email.html).not.toContain('Jetzt anmelden')
    expect(email.html).toContain('New passkey added')
  })
})
