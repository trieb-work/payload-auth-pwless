import type { Config } from 'payload'

import { initI18n } from '@payloadcms/translations'
import { de } from '@payloadcms/translations/languages/de'
import { en } from '@payloadcms/translations/languages/en'
import { describe, expect, it, vi } from 'vitest'

import { pluginTranslations } from '../../i18n/translations.js'
import { authPlugin } from '../../plugin.js'

const state = vi.hoisted(() => ({ i18n: undefined as unknown }))

vi.mock('@payloadcms/ui', () => ({ useTranslation: () => ({ i18n: state.i18n }) }))

const { usePluginT } = await import('./usePluginT.js')

// `initI18n` memoizes per language and context (a different context gives a fresh
// store), and Payload merges the app's translations into the language pack in
// place, so every call works on its own copy of the packs.
const pristine = { de: structuredClone(de), en: structuredClone(en) }

function packs() {
  return structuredClone(pristine)
}

async function useLanguage(
  language: 'de' | 'en',
  translations?: Record<string, unknown>,
  context: 'api' | 'client' = 'client',
) {
  const config = authPlugin({ serverURL: 'https://example.com' })({
    collections: [{ slug: 'users', auth: true, fields: [] }],
    endpoints: [],
    globals: [],
    i18n: { fallbackLanguage: 'en', supportedLanguages: packs() },
    routes: { admin: '/admin' },
  } as unknown as Config) as Config

  state.i18n = await initI18n({
    config: {
      fallbackLanguage: 'en',
      supportedLanguages: packs(),
      translations: translations ?? config.i18n?.translations,
    } as never,
    context,
    language,
  })

  return usePluginT()
}

describe('usePluginT', () => {
  it('renders the plugin copy, not the raw key, in German and English', async () => {
    const tDe = await useLanguage('de')
    const tEn = await useLanguage('en')

    expect(tDe('payloadAuthPlugin:magicLink.submit')).toBe(
      pluginTranslations.de.payloadAuthPlugin.magicLink.submit,
    )
    expect(tEn('payloadAuthPlugin:magicLink.submit')).toBe(
      pluginTranslations.en.payloadAuthPlugin.magicLink.submit,
    )
  })

  it('falls back to the built-in English copy when the store has no plugin strings', async () => {
    const t = await useLanguage('de', {}, 'api')

    expect(t('payloadAuthPlugin:magicLink.submit')).toBe(
      pluginTranslations.en.payloadAuthPlugin.magicLink.submit,
    )
  })

  it('returns the key itself only for a key that does not exist anywhere', async () => {
    const t = await useLanguage('en')

    expect(t('payloadAuthPlugin:nope.missing')).toBe('payloadAuthPlugin:nope.missing')
  })
})
