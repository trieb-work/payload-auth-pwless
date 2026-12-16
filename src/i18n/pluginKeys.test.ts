import type { Config } from 'payload'

import { initI18n } from '@payloadcms/translations'
import { de } from '@payloadcms/translations/languages/de'
import { en } from '@payloadcms/translations/languages/en'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

import { authPlugin } from '../plugin.js'
import { builtInEnglish, toPayloadKey } from './toPayloadKey.js'
import { pluginTranslations } from './translations.js'

type Tree = Record<string, unknown>

const componentsDir = join(__dirname, '..', 'components')

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name)

    if (entry.isDirectory()) {
      return sourceFiles(path)
    }

    return /\.tsx?$/.test(entry.name) && !/\.test\./.test(entry.name) ? [path] : []
  })
}

function leaves(tree: Tree, prefix: string): string[] {
  return Object.entries(tree).flatMap(([key, value]) =>
    value !== null && typeof value === 'object' ?
      leaves(value as Tree, `${prefix}.${key}`)
    : [`${prefix}.${key}`],
  )
}

/**
 * Every plugin key the components use: literal keys, plus the dynamic
 * `payloadAuthPlugin:errors.${…}` family (expanded to every `errors.*` entry).
 */
function usedKeys(): string[] {
  const keys = new Set<string>()

  for (const file of sourceFiles(componentsDir)) {
    const source = readFileSync(file, 'utf8')

    for (const match of source.matchAll(/['"`](payloadAuthPlugin:[\w.]+)['"`]/g)) {
      keys.add(match[1])
    }

    for (const match of source.matchAll(/`(payloadAuthPlugin:[\w.]+\.)\$\{/g)) {
      const group = match[1].slice('payloadAuthPlugin:'.length, -1)
      const tree = (pluginTranslations.en.payloadAuthPlugin as Tree)[group] as Tree

      for (const leaf of leaves(tree, `payloadAuthPlugin:${group}`)) {
        keys.add(leaf)
      }
    }
  }

  return [...keys].sort()
}

function walk(tree: unknown, path: string): unknown {
  return path
    .split('.')
    .reduce<unknown>(
      (current, segment) =>
        current !== null && typeof current === 'object' ? (current as Tree)[segment] : undefined,
      tree,
    )
}

/**
 * The plugin's own i18n output, resolved by Payload's real `initI18n` in the
 * `client` context: the same path `@payloadcms/next` takes to build the `t()`
 * that the admin components receive.
 */
const pristine = { de: structuredClone(de), en: structuredClone(en) }

async function i18nFor(language: 'de' | 'en') {
  // Payload merges app translations into the language pack in place: use copies.
  const supportedLanguages = structuredClone(pristine)

  const config = authPlugin({ serverURL: 'https://example.com' })({
    collections: [{ slug: 'users', auth: true, fields: [] }],
    endpoints: [],
    globals: [],
    i18n: { fallbackLanguage: 'en', supportedLanguages },
    routes: { admin: '/admin' },
  } as unknown as Config) as Config

  return initI18n({
    config: {
      fallbackLanguage: 'en',
      supportedLanguages,
      translations: config.i18n?.translations,
    } as never,
    context: 'client',
    language,
  })
}

describe('plugin translation keys used by the admin components', () => {
  const keys = usedKeys()

  it('finds the keys the components use', () => {
    expect(keys.length).toBeGreaterThan(30)
    expect(keys).toContain('payloadAuthPlugin:magicLink.submit')
    expect(keys).toContain('payloadAuthPlugin:errors.generic')
  })

  it('only uses keys that exist in the plugin copy', () => {
    for (const key of keys) {
      const path = key.slice('payloadAuthPlugin:'.length)

      expect(typeof walk(pluginTranslations.en.payloadAuthPlugin, path), key).toBe('string')
    }
  })

  for (const language of ['en', 'de'] as const) {
    it(`resolves every key through Payload's real i18n for ${language}`, async () => {
      const i18n = await i18nFor(language)

      for (const key of keys) {
        const path = key.slice('payloadAuthPlugin:'.length)
        const expected = walk(pluginTranslations[language].payloadAuthPlugin, path)
        const resolved = (i18n.t as unknown as (k: string) => string)(toPayloadKey(key))

        expect(resolved, key).not.toBe(toPayloadKey(key))
        expect(resolved, key).not.toContain('payloadAuthPlugin:')
        expect(resolved, key).toBe(expected)
      }
    })
  }

  it('interpolates variables through Payload', async () => {
    const i18n = await i18nFor('en')
    const resolved = (i18n.t as unknown as (k: string, v: Record<string, unknown>) => string)(
      toPayloadKey('payloadAuthPlugin:passkey.deleteConfirm'),
      { name: 'Laptop' },
    )

    expect(resolved).toContain('Laptop')
    expect(resolved).not.toContain('{{')
  })
})

describe('toPayloadKey', () => {
  it('converts every dot below the namespace into a colon', () => {
    expect(toPayloadKey('payloadAuthPlugin:magicLink.submit')).toBe(
      'payloadAuthPlugin:magicLink:submit',
    )
    expect(toPayloadKey('payloadAuthPlugin:a.b.c')).toBe('payloadAuthPlugin:a:b:c')
  })

  it('leaves keys without a namespace alone', () => {
    expect(toPayloadKey('plain.key')).toBe('plain.key')
  })
})

describe('builtInEnglish', () => {
  it('reads the English copy and interpolates', () => {
    expect(builtInEnglish('payloadAuthPlugin:magicLink.submit')).toBe(
      pluginTranslations.en.payloadAuthPlugin.magicLink.submit,
    )
    expect(builtInEnglish('payloadAuthPlugin:passkey.deleteConfirm', { name: 'Laptop' })).toContain(
      'Laptop',
    )
  })

  it('returns undefined for an unknown key', () => {
    expect(builtInEnglish('payloadAuthPlugin:nope.missing')).toBeUndefined()
  })
})
