'use client'

/**
 * Admin panel UI field for managing WebAuthn passkeys on a user document.
 *
 * Injected into the users collection by the plugin (see `adminUI` options).
 * Users can list, register, rename and delete their own passkeys; privileged
 * users (see the `webauthn.canManageUser` option) can view and remove passkeys
 * of other users, but registration is always restricted to the own profile.
 *
 * Styled exclusively with Payload admin CSS variables and utility classes, and
 * labelled through the admin panel's i18n store (`payloadAuthPlugin:…`).
 */

import { toast, useAuth, useDocumentInfo } from '@payloadcms/ui'
import React, { useCallback, useEffect, useState } from 'react'

import {
  DEFAULT_API_BASE,
  deletePasskey,
  guessDeviceName,
  listPasskeys,
  passkeyErrorKey,
  type PasskeyMetadata,
  registerPasskey,
  renamePasskey,
  supportsPasskeys,
} from './shared/passkeyClient.js'
import {
  classifyPasskeyLoadError,
  type PasskeyLoadFailure,
  passkeyLoadMessage,
} from './shared/passkeyLoadState.js'
import { usePluginT } from './shared/usePluginT.js'

function formatDate(dateString: null | string | undefined, fallback: string): string {
  if (!dateString) {
    return fallback
  }

  try {
    return new Date(dateString).toLocaleString(undefined, {
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      month: '2-digit',
      year: 'numeric',
    })
  } catch {
    return fallback
  }
}

export interface PasskeyManagementFieldProps {
  /**
   * Base URL of Payload's REST API (`serverURL` + `routes.api`). Injected by the
   * plugin from the app's config.
   * @default '/api'
   */
  apiBase?: string
}

export function PasskeyManagementField(props: PasskeyManagementFieldProps) {
  const { apiBase = DEFAULT_API_BASE } = props
  const t = usePluginT()
  const { user: currentUser } = useAuth()
  const { id: documentId } = useDocumentInfo()

  const [passkeys, setPasskeys] = useState<PasskeyMetadata[]>([])
  const [loading, setLoading] = useState(true)
  const [loadFailure, setLoadFailure] = useState<null | PasskeyLoadFailure>(null)
  const [busy, setBusy] = useState(false)
  const [editingId, setEditingId] = useState<null | string>(null)
  const [draftName, setDraftName] = useState('')

  // No document id means the create view: there is no user yet, so never fall
  // back to the signed-in admin's own passkeys.
  const targetUserId =
    documentId !== undefined && documentId !== null ? String(documentId) : undefined

  const isOwnProfile = targetUserId !== undefined && String(currentUser?.id) === targetUserId

  const load = useCallback(async () => {
    if (!targetUserId) {
      setLoading(false)
      return
    }

    try {
      setPasskeys(await listPasskeys({ apiBase, userId: targetUserId }))
      setLoadFailure(null)
    } catch (err) {
      setPasskeys([])
      setLoadFailure(classifyPasskeyLoadError(err))
    } finally {
      setLoading(false)
    }
  }, [apiBase, targetUserId])

  useEffect(() => {
    void load()
  }, [load])

  async function handleAdd() {
    setBusy(true)

    try {
      await registerPasskey(guessDeviceName(), apiBase)
      toast.success(t('payloadAuthPlugin:passkey.added'))
      await load()
    } catch (err) {
      toast.error(t(`payloadAuthPlugin:errors.${passkeyErrorKey(err)}`))
    } finally {
      setBusy(false)
    }
  }

  async function handleRename(id: number | string) {
    setBusy(true)

    try {
      await renamePasskey(id, draftName, apiBase)
      toast.success(t('payloadAuthPlugin:passkey.renamed'))
      setEditingId(null)
      await load()
    } catch {
      toast.error(t('payloadAuthPlugin:errors.generic'))
    } finally {
      setBusy(false)
    }
  }

  async function handleDelete(passkey: PasskeyMetadata) {
    const name = passkey.deviceName || t('payloadAuthPlugin:passkey.passkeyDefaultName')

    if (!window.confirm(t('payloadAuthPlugin:passkey.deleteConfirm', { name }))) {
      return
    }

    setBusy(true)

    try {
      await deletePasskey(passkey.id, apiBase)
      toast.success(t('payloadAuthPlugin:passkey.deleted'))
      await load()
    } catch {
      toast.error(t('payloadAuthPlugin:errors.generic'))
    } finally {
      setBusy(false)
    }
  }

  if (!targetUserId) {
    return (
      <p
        data-testid="passkey-management-create-hint"
        style={{ color: 'var(--theme-elevation-500, #6B7280)', fontSize: '0.875rem' }}
      >
        {t('payloadAuthPlugin:passkey.saveOnProfileHint')}
      </p>
    )
  }

  if (loading) {
    return (
      <p style={{ color: 'var(--theme-elevation-500, #6B7280)' }}>
        {t('payloadAuthPlugin:common.loading')}
      </p>
    )
  }

  const loadMessage = passkeyLoadMessage(loadFailure)
  const canAddPasskey = isOwnProfile && supportsPasskeys()

  return (
    <div data-testid="passkey-management">
      <p style={{ fontWeight: 600, margin: '0 0 0.75rem' }}>
        {t('payloadAuthPlugin:passkey.managementHeading')}
      </p>

      {loadMessage && (
        <p
          data-testid={
            loadMessage.tone === 'error' ? 'passkey-management-error' : 'passkey-management-hint'
          }
          role={loadMessage.tone === 'error' ? 'alert' : undefined}
          style={{
            color:
              loadMessage.tone === 'error' ?
                'var(--theme-error-500, #e74c3c)'
              : 'var(--theme-elevation-500, #6B7280)',
            fontSize: '0.875rem',
          }}
        >
          {t(`payloadAuthPlugin:${loadMessage.key}`)}
        </p>
      )}

      {!loadFailure && passkeys.length === 0 && (
        <p style={{ color: 'var(--theme-elevation-500, #6B7280)', fontSize: '0.875rem' }}>
          {t('payloadAuthPlugin:passkey.empty')}
        </p>
      )}

      <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {passkeys.map((passkey) => (
          <li
            key={String(passkey.id)}
            style={{
              alignItems: 'center',
              borderBottom: '1px solid var(--theme-elevation-100, #eee)',
              display: 'flex',
              flexWrap: 'wrap',
              gap: '0.5rem',
              justifyContent: 'space-between',
              padding: '0.6rem 0',
            }}
          >
            <div style={{ flex: '1 1 14rem' }}>
              {editingId === String(passkey.id) ?
                <input
                  aria-label={t('payloadAuthPlugin:passkey.deviceNameLabel')}
                  className="field-type text"
                  onChange={(event) => setDraftName(event.target.value)}
                  placeholder={t('payloadAuthPlugin:passkey.deviceNamePlaceholder')}
                  style={{
                    border: '1px solid var(--theme-elevation-150, #e2e2e2)',
                    borderRadius: '3px',
                    padding: '0.35rem 0.5rem',
                    width: '100%',
                  }}
                  type="text"
                  value={draftName}
                />
              : <span style={{ fontWeight: 500 }}>
                  {passkey.deviceName || t('payloadAuthPlugin:passkey.passkeyDefaultName')}
                </span>
              }
              <div style={{ color: 'var(--theme-elevation-500, #6B7280)', fontSize: '0.75rem' }}>
                {t('payloadAuthPlugin:passkey.createdAt')}: {formatDate(passkey.createdAt, '—')} ·{' '}
                {t('payloadAuthPlugin:passkey.lastUsedAt')}:{' '}
                {formatDate(passkey.lastUsedAt, t('payloadAuthPlugin:passkey.neverUsed'))}
              </div>
            </div>

            <div style={{ display: 'flex', gap: '0.4rem' }}>
              {editingId === String(passkey.id) ?
                <>
                  <button
                    className="btn btn--style-primary btn--size-small"
                    disabled={busy}
                    onClick={() => handleRename(passkey.id)}
                    style={{ cursor: 'pointer' }}
                    type="button"
                  >
                    {t('payloadAuthPlugin:common.save')}
                  </button>
                  <button
                    className="btn btn--style-secondary btn--size-small"
                    disabled={busy}
                    onClick={() => setEditingId(null)}
                    style={{ cursor: 'pointer' }}
                    type="button"
                  >
                    {t('payloadAuthPlugin:common.cancel')}
                  </button>
                </>
              : <>
                  <button
                    className="btn btn--style-secondary btn--size-small"
                    disabled={busy}
                    onClick={() => {
                      setEditingId(String(passkey.id))
                      setDraftName(passkey.deviceName || '')
                    }}
                    style={{ cursor: 'pointer' }}
                    type="button"
                  >
                    {t('payloadAuthPlugin:passkey.rename')}
                  </button>
                  <button
                    className="btn btn--style-secondary btn--size-small"
                    disabled={busy}
                    onClick={() => handleDelete(passkey)}
                    style={{ cursor: 'pointer' }}
                    type="button"
                  >
                    {t('payloadAuthPlugin:passkey.delete')}
                  </button>
                </>
              }
            </div>
          </li>
        ))}
      </ul>

      {canAddPasskey && (
        <button
          className="btn btn--style-primary btn--size-medium"
          data-testid="passkey-add"
          disabled={busy}
          onClick={handleAdd}
          style={{ cursor: 'pointer', marginTop: '1rem' }}
          type="button"
        >
          {t('payloadAuthPlugin:passkey.addPromptAccept')}
        </button>
      )}
    </div>
  )
}

export default PasskeyManagementField
