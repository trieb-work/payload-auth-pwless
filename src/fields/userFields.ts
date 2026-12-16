import type { Field, FieldAccess } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types.js'

/**
 * Field-level access for the fields only the plugin may write (linked social
 * identities, last-login metadata).
 *
 * `admin.readOnly` is a UI hint, not a permission: any collection that lets a
 * user update their own document (a common setup) would otherwise let that user
 * `PATCH` these fields over REST — e.g. writing a victim's provider id into their
 * own `socialAccounts`, so the victim's next provider login lands in the
 * attacker's account. The plugin writes them through the Local API, which skips
 * field access (`overrideAccess` defaults to `true`).
 */
const pluginManaged: FieldAccess = () => false

/**
 * `applicationContext` decides which app a session belongs to and is part of the
 * JWT (`saveToJWT`). Whoever may edit *other* users (an admin, per the
 * collection's own access rules) may set it; a user may not change their own.
 * Anonymous creation cannot choose it either — the context comes from the
 * plugin's flows, which write through the Local API.
 */
const notSelfServe: FieldAccess = ({ id, req }) => {
  const user = req.user

  if (!user) {
    return false
  }

  return id === undefined || String(user.id) !== String(id)
}

/**
 * Builds the fields injected into the users collection by the plugin.
 * These are added to the existing fields without removing anything.
 *
 * The `email` field is intentionally NOT added here: Payload injects it (with
 * lowercasing and `required`/`unique` validation) for every auth collection
 * whose local strategy is enabled, and that is exactly the mode this plugin
 * requires for native session parity. Adding a second `email` field would make
 * Payload reject the config.
 */
export function buildUserFields(options: ResolvedAuthPluginOptions): Field[] {
  const contextNames = Object.keys(options.contexts)

  const fields: Field[] = []

  if (options.enableOnboarding) {
    fields.push(
      {
        name: 'firstName',
        type: 'text',
        admin: {
          description: 'First name of the user',
        },
        label: { de: 'Vorname', en: 'First name' },
      },
      {
        name: 'lastName',
        type: 'text',
        admin: {
          description: 'Last name of the user',
        },
        label: { de: 'Nachname', en: 'Last name' },
      },
      {
        name: 'onboardingComplete',
        type: 'checkbox',
        admin: {
          description: 'Whether the user has completed the onboarding process',
          position: 'sidebar',
        },
        defaultValue: false,
        label: { de: 'Onboarding abgeschlossen', en: 'Onboarding complete' },
      },
    )
  }

  if (contextNames.length > 0) {
    fields.push({
      name: 'applicationContext',
      type: 'select',
      access: { create: notSelfServe, update: notSelfServe },
      admin: {
        description: 'The application context this user belongs to',
        position: 'sidebar',
      },
      defaultValue: options.defaultContext,
      label: { de: 'Anwendungskontext', en: 'Application context' },
      options: contextNames.map((ctx) => ({ label: ctx, value: ctx })),
      saveToJWT: true,
    })
  }

  if (options.enableOAuth) {
    fields.push({
      name: 'socialAccounts',
      type: 'array',
      access: { create: pluginManaged, update: pluginManaged },
      admin: {
        description: 'Linked social login accounts. Managed automatically.',
        readOnly: true,
      },
      fields: [
        {
          name: 'provider',
          type: 'text',
          admin: { readOnly: true },
          index: true,
          required: true,
        },
        {
          name: 'providerId',
          type: 'text',
          admin: { readOnly: true },
          index: true,
          required: true,
        },
        {
          name: 'email',
          type: 'email',
          admin: { readOnly: true },
        },
      ],
      label: { de: 'Verknüpfte Konten', en: 'Linked accounts' },
    })
  }

  fields.push(
    {
      name: 'lastLoginAt',
      type: 'date',
      access: { create: pluginManaged, update: pluginManaged },
      admin: {
        description: 'Timestamp of the last successful login',
        position: 'sidebar',
        readOnly: true,
      },
      label: { de: 'Letzte Anmeldung', en: 'Last login' },
    },
    {
      name: 'lastLoginIp',
      type: 'text',
      access: { create: pluginManaged, update: pluginManaged },
      admin: {
        description: 'IP address of the last login',
        position: 'sidebar',
        readOnly: true,
      },
      label: { de: 'IP der letzten Anmeldung', en: 'Last login IP' },
    },
  )

  // Passkey management UI in the admin panel (list / add / rename / delete)
  if (options.enableWebAuthn && options.adminUI.enabled && options.adminUI.passkeyManagementField) {
    fields.push({
      name: 'passkeyManagement',
      type: 'ui',
      admin: {
        components: {
          Field: {
            clientProps: { apiBase: options.clientApiBase },
            path: '@trieb.work/payload-auth-pwless/client#PasskeyManagementField',
          },
        },
      },
      label: { de: 'Passkeys', en: 'Passkeys' },
    })
  }

  return fields
}
