import { describe, expect, it } from 'vitest'

import { pluginTranslations, pluginTranslationsFor, resolveLanguage } from './translations.js'

type Tree = Record<string, unknown>

function flattenKeys(tree: Tree, prefix = ''): string[] {
  return Object.entries(tree).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key

    return value !== null && typeof value === 'object' ? flattenKeys(value as Tree, path) : [path]
  })
}

function read(tree: Tree, path: string): unknown {
  return path.split('.').reduce<unknown>((current, segment) => {
    if (current === null || typeof current !== 'object') {
      return undefined
    }
    return (current as Tree)[segment]
  }, tree)
}

describe('plugin translations', () => {
  it('ships both German and English', () => {
    expect(Object.keys(pluginTranslations).sort()).toEqual(['de', 'en'])
  })

  it('has exactly the same keys in both languages', () => {
    const de = flattenKeys(pluginTranslations.de as unknown as Tree)
    const en = flattenKeys(pluginTranslations.en as unknown as Tree)

    expect(de.length).toBeGreaterThan(20)
    expect([...de].sort()).toEqual([...en].sort())
  })

  it('has no empty strings', () => {
    for (const language of ['de', 'en'] as const) {
      for (const key of flattenKeys(pluginTranslations[language] as unknown as Tree)) {
        const value = read(pluginTranslations[language] as unknown as Tree, key)
        expect(typeof value, `${language}.${key}`).toBe('string')
        expect(String(value).length, `${language}.${key}`).toBeGreaterThan(0)
      }
    }
  })

  it('keeps interpolation placeholders identical across languages', () => {
    const de = pluginTranslations.de.payloadAuthPlugin.passkey.deleteConfirm
    const en = pluginTranslations.en.payloadAuthPlugin.passkey.deleteConfirm

    expect(de).toContain('{{name}}')
    expect(en).toContain('{{name}}')
  })

  it('falls back to English for unknown languages', () => {
    expect(pluginTranslationsFor('de')).toBe(pluginTranslations.de)
    expect(pluginTranslationsFor('en')).toBe(pluginTranslations.en)
    expect(pluginTranslationsFor('fr')).toBe(pluginTranslations.en)
    expect(pluginTranslationsFor(undefined)).toBe(pluginTranslations.en)
  })
})

describe('resolveLanguage', () => {
  it('accepts de/en and German variants', () => {
    expect(resolveLanguage('de')).toBe('de')
    expect(resolveLanguage('de-DE')).toBe('de')
    expect(resolveLanguage('en-US')).toBe('en')
  })

  it('defaults to English instead of producing empty mails', () => {
    expect(resolveLanguage('fa')).toBe('en')
    expect(resolveLanguage(null)).toBe('en')
  })
})
