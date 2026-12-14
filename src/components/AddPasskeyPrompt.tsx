'use client'

/**
 * "Add a passkey for this device?" prompt.
 *
 * Injected into `admin.components.beforeDashboard` by the plugin. It shows up
 * once per device after a successful login as long as the account has no
 * passkey yet, and stays out of the way otherwise:
 *
 * - the dismissal ("Later") is remembered per device for `reminderDays`,
 * - once a passkey exists for the account the prompt never returns,
 * - browsers without WebAuthn support never see it.
 *
 * Styled with Payload admin CSS variables only; no stylesheet is bundled.
 */

import { toast } from '@payloadcms/ui'
import React, { useEffect, useState } from 'react'

import {
  DEFAULT_API_BASE,
  dismissPasskeyPrompt,
  guessDeviceName,
  isPasskeyPromptDismissed,
  listPasskeys,
  passkeyErrorKey,
  registerPasskey,
  supportsPasskeys,
} from './shared/passkeyClient.js'
import { usePluginT } from './shared/usePluginT.js'

export interface AddPasskeyPromptProps {
  /**
   * Base URL of Payload's REST API (`serverURL` + `routes.api`). Injected by the
   * plugin from the app's config.
   * @default '/api'
   */
  apiBase?: string
  /**
   * How long a dismissal is honoured, in days. Mirrors
   * `webauthn.promptReminderDays`.
   * @default 30
   */
  reminderDays?: number
}

export function AddPasskeyPrompt(props: AddPasskeyPromptProps) {
  const { apiBase = DEFAULT_API_BASE, reminderDays = 30 } = props

  const t = usePluginT()
  const [visible, setVisible] = useState(false)
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(false)

  useEffect(() => {
    let cancelled = false

    const check = async () => {
      if (!supportsPasskeys() || isPasskeyPromptDismissed(reminderDays)) {
        return
      }

      try {
        const credentials = await listPasskeys({ apiBase })

        // Only nag accounts that have no passkey at all: a synced passkey on
        // another device is already usable here.
        if (!cancelled && credentials.length === 0) {
          setVisible(true)
        }
      } catch {
        // Not signed in (or the endpoint is disabled) — stay silent.
      }
    }

    void check()

    return () => {
      cancelled = true
    }
  }, [apiBase, reminderDays])

  if (!visible) {
    return null
  }

  async function handleAdd() {
    setBusy(true)

    try {
      await registerPasskey(guessDeviceName(), apiBase)
      setDone(true)
      setVisible(false)
      toast.success(t('payloadAuthPlugin:passkey.added'))
    } catch (err) {
      toast.error(t(`payloadAuthPlugin:errors.${passkeyErrorKey(err)}`))
    } finally {
      setBusy(false)
    }
  }

  if (done) {
    return null
  }

  return (
    <div
      data-testid="add-passkey-prompt"
      style={{
        alignItems: 'center',
        background: 'var(--theme-elevation-50, #f7f7f7)',
        border: '1px solid var(--theme-elevation-150, #e2e2e2)',
        borderRadius: '3px',
        display: 'flex',
        flexWrap: 'wrap',
        gap: '1rem',
        justifyContent: 'space-between',
        marginBottom: '1.5rem',
        padding: '1rem 1.25rem',
      }}
    >
      <div style={{ flex: '1 1 18rem' }}>
        <p style={{ fontWeight: 600, margin: '0 0 0.25rem' }}>
          {t('payloadAuthPlugin:passkey.addPromptTitle')}
        </p>
        <p
          style={{
            color: 'var(--theme-elevation-500, #6B7280)',
            fontSize: '0.875rem',
            margin: 0,
          }}
        >
          {t('payloadAuthPlugin:passkey.addPromptBody')}
        </p>
      </div>
      <div style={{ display: 'flex', gap: '0.5rem' }}>
        <button
          className="btn btn--style-primary btn--size-medium"
          data-testid="add-passkey-accept"
          disabled={busy}
          onClick={handleAdd}
          style={{ cursor: 'pointer' }}
          type="button"
        >
          {t('payloadAuthPlugin:passkey.addPromptAccept')}
        </button>
        <button
          className="btn btn--style-secondary btn--size-medium"
          data-testid="add-passkey-dismiss"
          disabled={busy}
          onClick={() => {
            dismissPasskeyPrompt()
            setVisible(false)
          }}
          style={{ cursor: 'pointer' }}
          type="button"
        >
          {t('payloadAuthPlugin:passkey.addPromptDismiss')}
        </button>
      </div>
    </div>
  )
}

export default AddPasskeyPrompt
