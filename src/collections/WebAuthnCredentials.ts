import type { CollectionConfig } from 'payload'

import { asCollectionSlug } from '../utilities/collectionSlug.js'

/**
 * Stores WebAuthn/Passkey credentials. Each document represents one registered
 * authenticator device for a user. Stored in a dedicated collection (instead of
 * a user sub-array) for query/uniqueness advantages and multi-device support.
 *
 * ACCESS MODEL
 * ------------
 * The generic REST/Local API is completely closed for this collection, and the
 * `user`, `credentialID` and `publicKey` fields are additionally locked on the
 * field level. Credentials are only ever created by
 * `/api/auth/webauthn/register-verify` after a verified attestation, always
 * bound to the *authenticated session user*.
 *
 * v0.2.0 allowed any authenticated user to `POST /api/webauthn-credentials`
 * with an arbitrary `user` value. An attacker could therefore attach their own
 * passkey to somebody else's account and then sign in as that person, because
 * the login flow trusted the credential document's owner.
 */
export function buildWebAuthnCredentialsCollection(args: {
  usersSlug: string
  webauthnSlug: string
}): CollectionConfig {
  const { usersSlug, webauthnSlug } = args

  return {
    slug: webauthnSlug,
    access: {
      create: () => false,
      delete: () => false,
      read: () => false,
      update: () => false,
    },
    admin: {
      description: 'WebAuthn/Passkey credentials for passwordless authentication',
      hidden: true,
    },
    fields: [
      {
        name: 'user',
        type: 'relationship',
        access: {
          create: () => false,
          update: () => false,
        },
        index: true,
        relationTo: asCollectionSlug(usersSlug),
        required: true,
      },
      {
        name: 'credentialID',
        type: 'text',
        access: {
          create: () => false,
          update: () => false,
        },
        admin: { readOnly: true },
        index: true,
        required: true,
        unique: true,
      },
      {
        name: 'publicKey',
        type: 'textarea',
        access: {
          create: () => false,
          update: () => false,
        },
        admin: { readOnly: true },
        required: true,
      },
      {
        name: 'counter',
        type: 'number',
        admin: { readOnly: true },
        defaultValue: 0,
        min: 0,
      },
      {
        // Written by the plugin, never taken from the request body: transport
        // values are only used to hint the browser during login.
        name: 'transports',
        type: 'json',
        access: {
          create: () => false,
          update: () => false,
        },
        admin: {
          description: 'Authenticator transports (usb, ble, nfc, internal)',
          readOnly: true,
        },
      },
      {
        name: 'deviceType',
        type: 'text',
        access: {
          create: () => false,
          update: () => false,
        },
        admin: { readOnly: true },
      },
      {
        name: 'backedUp',
        type: 'checkbox',
        access: {
          create: () => false,
          update: () => false,
        },
        admin: { readOnly: true },
      },
      {
        name: 'deviceName',
        type: 'text',
        admin: {
          description: 'User-assigned name for this device/passkey',
        },
        maxLength: 64,
      },
      {
        name: 'lastUsedAt',
        type: 'date',
        admin: { readOnly: true },
      },
    ],
    timestamps: true,
  }
}
