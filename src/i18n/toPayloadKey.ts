import { pluginTranslations } from './translations.js'

type Tree = { [key: string]: string | Tree }

/**
 * Converts a plugin translation key such as `payloadAuthPlugin:magicLink.submit`
 * into the form Payload's `t()` understands.
 *
 * Payload splits a key on `:` only and walks its translation tree one segment
 * per `:`. The plugin's strings are nested (`payloadAuthPlugin → magicLink →
 * submit`), so everything below the namespace has to be separated by `:` as
 * well; a `.` is looked up as part of a single segment and is never found.
 */
export function toPayloadKey(key: string): string {
  const namespaceEnd = key.indexOf(':')

  if (namespaceEnd === -1) {
    return key
  }

  return key.slice(0, namespaceEnd + 1) + key.slice(namespaceEnd + 1).replace(/\./g, ':')
}

/**
 * Looks a plugin key up in the plugin's built-in English copy. Returns
 * `undefined` for a key that does not exist. Used as the last resort when
 * Payload's i18n store does not know the key (for instance a custom language
 * whose translations were replaced wholesale by the app).
 */
export function builtInEnglish(
  key: string,
  variables?: Record<string, unknown>,
): string | undefined {
  const value = toPayloadKey(key)
    .split(':')
    .reduce<string | Tree | undefined>(
      (current, segment) =>
        current !== undefined && typeof current === 'object' ? current[segment] : undefined,
      pluginTranslations.en as unknown as Tree,
    )

  if (typeof value !== 'string') {
    return undefined
  }

  return value.replace(/\{\{\s*(\w+)\s*\}\}/g, (match, name: string) =>
    variables && name in variables ? String(variables[name]) : match,
  )
}
