import { describe, expect, it } from 'vitest'

import { resolveOptions } from '../types.js'
import {
  buildMagicLinkEmail,
  buildPasskeyAddedEmail,
  resolveEmailBranding,
  resolveEmailConfig,
  resolveEmailFrom,
} from './emailTemplates.js'

const base = resolveOptions({
  email: {
    branding: {
      footerText: 'Legal: example.com/legal',
      logoUrl: 'https://cdn.example.com/logo.png',
      primaryColor: '#0f62fe',
      productName: 'Example Inc.',
    },
  },
  rpName: 'Example Inc.',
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
    const branding = resolveEmailBranding({}, 'en', 'Example Inc.')

    expect(branding.productName).toBe('Example Inc.')
    expect(branding.primaryColor).toBe('#2563eb')
    expect(branding.locale).toBe('en')
  })

  it('accepts hex colors only; anything else would end up inside a style attribute', () => {
    for (const color of ['#0f62fe', '#abc', '#AABBCCDD']) {
      expect(
        resolveEmailBranding({ branding: { primaryColor: color } }, 'en', 'X').primaryColor,
      ).toBe(color)
    }

    for (const color of [
      'red',
      'url(javascript:alert(1))',
      '#12',
      '#12345',
      '#zzzzzz',
      '#fff;background:url(https://evil.test/x)',
      '#fff" onmouseover="alert(1)',
    ]) {
      expect(
        resolveEmailBranding({ branding: { primaryColor: color } }, 'en', 'X').primaryColor,
      ).toBe('#2563eb')
    }
  })

  it('lets an explicit locale win over the request language', () => {
    const branding = resolveEmailBranding({ branding: { locale: 'de' } }, 'en', 'Example')

    expect(branding.locale).toBe('de')
  })
})

describe('buildMagicLinkEmail', () => {
  it('renders German copy with branding, inline CSS and a plain-text alternative', async () => {
    const email = await buildMagicLinkEmail(base, {
      email: 'alex@example.com',
      language: 'de',
      recipientName: 'Alex',
      url: 'https://example.com/admin/login?token=abc',
    })

    expect(email.subject).toContain('Example Inc.')
    expect(email.html).toContain('Hallo Alex,')
    expect(email.html).toContain('https://cdn.example.com/logo.png')
    expect(email.html).toContain('#0f62fe')
    expect(email.html).toContain('Legal: example.com/legal')
    expect(email.html).toContain('https://example.com/admin/login?token=abc')
    expect(email.html).toContain('inline-block;padding:14px 32px')
    expect(email.html).toContain('@media only screen and (max-width:600px)')
    expect(email.html).toContain('lang="de"')

    // Plain-text alternative.
    expect(email.text).toContain('Hallo Alex,')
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

  it('escapes the default footer (the product name) exactly once', async () => {
    const options = resolveOptions({
      email: { branding: { productName: 'Acme & Sons <Ltd>' } },
      serverURL: 'https://example.com',
    })

    const email = await buildMagicLinkEmail(options, {
      email: 'jane@example.com',
      language: 'en',
      url: 'https://example.com/login?token=abc',
    })

    expect(email.html).toContain('Acme &amp; Sons &lt;Ltd&gt;')
    expect(email.html).not.toContain('&amp;amp;')
    expect(email.html).not.toContain('&amp;lt;')
  })

  it('does not write an unsafe brand color into the markup', async () => {
    const options = resolveOptions({
      email: { branding: { primaryColor: '#fff;background:url(https://evil.test/x)' } },
      serverURL: 'https://example.com',
    })

    const email = await buildMagicLinkEmail(options, {
      email: 'jane@example.com',
      language: 'en',
      url: 'https://example.com/login?token=abc',
    })

    expect(email.html).not.toContain('evil.test')
    expect(email.html).toContain('#2563eb')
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
      rpName: 'Example Inc.',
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

  it('lets a per-language subject and translate replace a static email.subject', async () => {
    const options = resolveOptions({
      email: {
        messages: { de: { subject: 'Eigener Betreff' } },
        subject: 'Static subject',
        translate: ({ defaultText, key, language }) =>
          key === 'subject' && language === 'fr' ? `${defaultText} (fr)` : undefined,
      },
      rpName: 'Example Inc.',
      serverURL: 'https://example.com',
    })
    const base = { email: 'a@example.com', url: 'https://example.com/x' }

    expect((await buildMagicLinkEmail(options, { ...base, language: 'de' })).subject).toBe(
      'Eigener Betreff',
    )
    expect((await buildMagicLinkEmail(options, { ...base, language: 'en' })).subject).toBe(
      'Static subject',
    )
    expect((await buildMagicLinkEmail(options, { ...base, language: 'fr' })).subject).toBe(
      'Static subject (fr)',
    )
  })

  it('adds a language the plugin does not ship, elsewhere falling back to English', async () => {
    const options = resolveOptions({
      email: { messages: { fr: { subject: 'Votre lien de connexion' } } },
      rpName: 'Example Inc.',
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
      rpName: 'Example Inc.',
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
      rpName: 'Example Inc.',
      serverURL: 'https://example.com',
    })

    const email = await buildMagicLinkEmail(options, {
      email: 'a@example.com',
      language: 'de',
      url: 'https://example.com/x',
    })

    expect(email.html).toContain('Anmeldung!')
    // `translate` runs after `messages`, so it sees the app's own text.
    expect(seen).toContain('magicLink:de:title:Anmeldung:Example Inc.')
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
