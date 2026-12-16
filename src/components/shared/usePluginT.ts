'use client'

import { useTranslation } from '@payloadcms/ui'

import { builtInEnglish, toPayloadKey } from '../../i18n/toPayloadKey.js'

/**
 * Thin wrapper around Payload's translation function.
 *
 * The plugin ships its strings in the admin panel's own i18n store under the
 * `payloadAuthPlugin` namespace (see `src/i18n/translations.ts`), so the UI
 * follows the panel's language switcher and the consuming app can override any
 * string through `config.i18n.translations`. The cast keeps the call sites free
 * of Payload's internal translation-key union, which cannot know about plugin
 * namespaces.
 */
export type PluginT = (key: string, variables?: Record<string, unknown>) => string

export function usePluginT(): PluginT {
  const { i18n } = useTranslation()

  return (key: string, variables?: Record<string, unknown>): string => {
    // Payload's t() walks the translation tree on ':' only, so the plugin's
    // 'group.key' paths must become 'group:key' before the lookup.
    const path = toPayloadKey(key)
    const result = (i18n.t as unknown as (k: string, v?: Record<string, unknown>) => string)(
      path,
      variables,
    )

    // A miss is not an empty string: Payload logs "key not found" and returns
    // the lookup path itself. Fall back to the built-in English copy rather than
    // rendering a raw key.
    if (typeof result === 'string' && result.length > 0 && result !== path) {
      return result
    }

    return builtInEnglish(key, variables) ?? key
  }
}
