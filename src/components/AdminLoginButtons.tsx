'use client'

/**
 * Passkey + OAuth login options for the Payload admin panel.
 *
 * Injected into `admin.components.afterLogin` by the plugin (see the
 * `adminUI` options): a divider, optional OAuth provider buttons, and a
 * "Sign in with passkey" button. Passkey autofill (conditional UI) is offered
 * by `AdminMagicLinkLogin` on the email field.
 *
 * Styled exclusively with Payload admin CSS variables and utility classes, and
 * labelled through the admin panel's i18n store (`payloadAuthPlugin:…`).
 */

import React, { useState } from 'react'

import {
  authenticateWithPasskey,
  DEFAULT_API_BASE,
  passkeyErrorKey,
} from './shared/passkeyClient.js'
import { usePluginT } from './shared/usePluginT.js'

export interface AdminLoginButtonsProps {
  /**
   * Base URL of Payload's REST API (`serverURL` + `routes.api`). Injected by the
   * plugin from the app's config.
   * @default '/api'
   */
  apiBase?: string
  /**
   * Application context appended to the OAuth initiate URL (`?context=`).
   * Omitted when not configured.
   */
  context?: string
  /**
   * OAuth providers to render buttons for. Only pass providers that are
   * actually configured — the plugin resolves this automatically when
   * injecting the component.
   */
  oauthProviders?: string[]
  /**
   * Where to redirect after a successful login.
   * @default '/admin'
   */
  redirectPath?: string
  /**
   * Whether to render the passkey login button.
   * @default true
   */
  showPasskey?: boolean
}

function providerLabel(provider: string): string {
  switch (provider) {
    case 'facebook':
      return 'Facebook'
    case 'google':
      return 'Google'
    case 'microsoft':
      return 'Microsoft'
    default:
      return provider.charAt(0).toUpperCase() + provider.slice(1)
  }
}

/**
 * Microsoft's official four-square logo (Microsoft Learn: "Sign in with
 * Microsoft branding guidelines", asset `ms-symbollockup_mssymbol_19.svg`).
 * Unaltered, as the guidelines require.
 */
function MicrosoftLogo() {
  return (
    <svg
      aria-hidden="true"
      data-testid="microsoft-logo"
      height="21"
      viewBox="0 0 21 21"
      width="21"
      xmlns="http://www.w3.org/2000/svg"
    >
      <rect fill="#f25022" height="9" width="9" x="1" y="1" />
      <rect fill="#00a4ef" height="9" width="9" x="1" y="11" />
      <rect fill="#7fba00" height="9" width="9" x="11" y="1" />
      <rect fill="#ffb900" height="9" width="9" x="11" y="11" />
    </svg>
  )
}

/**
 * Per-provider button content. Providers without an entry render their plain
 * name; Microsoft's branding guidelines require its logo and a "Sign in with"
 * label.
 */
const PROVIDER_BUTTONS: Record<string, { labelKey: string; Logo: () => React.JSX.Element }> = {
  microsoft: { labelKey: 'payloadAuthPlugin:oauth.signInWithMicrosoft', Logo: MicrosoftLogo },
}

export function AdminLoginButtons(props: AdminLoginButtonsProps) {
  const {
    apiBase = DEFAULT_API_BASE,
    context,
    oauthProviders = [],
    redirectPath = '/admin',
    showPasskey = true,
  } = props

  const t = usePluginT()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<null | string>(null)

  const hasAnyButton = showPasskey || oauthProviders.length > 0

  if (!hasAnyButton) {
    return null
  }

  async function handlePasskeyLogin() {
    setBusy(true)
    setError(null)

    try {
      await authenticateWithPasskey({ apiBase, mediation: 'optional' })
      window.location.assign(redirectPath)
    } catch (err) {
      setError(t(`payloadAuthPlugin:errors.${passkeyErrorKey(err)}`))
    } finally {
      setBusy(false)
    }
  }

  function oauthHref(provider: string): string {
    const params = new URLSearchParams({ returnUrl: redirectPath })
    if (context) {
      params.set('context', context)
    }
    return `${apiBase}/auth/oauth/${provider}?${params.toString()}`
  }

  return (
    <div data-testid="admin-login-buttons" style={{ marginTop: '1.5rem' }}>
      <div
        style={{
          borderTop: '1px solid var(--theme-elevation-150, #e2e2e2)',
          margin: '1rem 0',
        }}
      />
      {error && (
        <p
          data-testid="admin-login-buttons-error"
          role="alert"
          style={{
            color: 'var(--theme-error-500, #e74c3c)',
            fontSize: '0.875rem',
            marginBottom: '0.5rem',
          }}
        >
          {error}
        </p>
      )}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
        {showPasskey && (
          <button
            className="btn btn--style-secondary btn--size-medium"
            data-testid="admin-passkey-login-button"
            disabled={busy}
            onClick={handlePasskeyLogin}
            style={{ cursor: 'pointer', width: '100%' }}
            type="button"
          >
            {busy ?
              t('payloadAuthPlugin:common.loading')
            : t('payloadAuthPlugin:passkey.loginButton')}
          </button>
        )}
        {oauthProviders.map((provider) => {
          const branded = PROVIDER_BUTTONS[provider]

          return (
            <a
              className="btn btn--style-secondary btn--size-medium"
              data-testid={`admin-oauth-${provider}`}
              href={oauthHref(provider)}
              key={provider}
              style={{
                alignItems: 'center',
                cursor: 'pointer',
                display: 'flex',
                gap: '0.5rem',
                justifyContent: 'center',
                textAlign: 'center',
                textDecoration: 'none',
                width: '100%',
              }}
            >
              {branded ?
                <>
                  <branded.Logo />
                  {t(branded.labelKey)}
                </>
              : providerLabel(provider)}
            </a>
          )
        })}
      </div>
    </div>
  )
}

export default AdminLoginButtons
