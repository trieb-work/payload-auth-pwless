'use client'

/**
 * Magic link login form for the Payload admin panel.
 *
 * Injected into `admin.components.beforeLogin` by the plugin (see the
 * `adminUI` options). Handles
 * - requesting a magic link,
 * - verifying a `?token=` from the magic link URL,
 * - passkey login (button + conditional-UI autofill on the email field).
 *
 * Styled exclusively with Payload admin CSS variables and utility classes, and
 * labelled through the admin panel's own i18n store (`payloadAuthPlugin:…`).
 */

import { useRouter, useSearchParams } from 'next/navigation'
import React, { useEffect, useRef, useState } from 'react'

import {
  ApiError,
  authenticateWithPasskey,
  DEFAULT_API_BASE,
  passkeyErrorKey,
  supportsConditionalUI,
} from './shared/passkeyClient.js'
import { usePluginT } from './shared/usePluginT.js'

export interface AdminMagicLinkLoginProps {
  /**
   * Base URL of Payload's REST API (`serverURL` + `routes.api`). Injected by the
   * plugin from the app's config.
   * @default '/api'
   */
  apiBase?: string
  /**
   * Application context sent with the magic link request
   * (`applicationContext` body field). Omitted when not configured.
   */
  context?: string
  /**
   * Placeholder for the email input.
   * @default 'name@example.com'
   */
  emailPlaceholder?: string
  /**
   * Offer a passkey login button and conditional-UI autofill.
   * @default true
   */
  promptAfterLogin?: boolean
  /**
   * Where to redirect after successful verification.
   * @default '/admin'
   */
  redirectPath?: string
  /**
   * Render the passkey button + autofill (mirrors `enableWebAuthn`).
   * @default true
   */
  showPasskey?: boolean
}

export function AdminMagicLinkLogin(props: AdminMagicLinkLoginProps) {
  const {
    apiBase = DEFAULT_API_BASE,
    context,
    emailPlaceholder = 'name@example.com',
    redirectPath = '/admin',
    showPasskey = true,
  } = props

  const t = usePluginT()
  const [email, setEmail] = useState('')
  const [isSending, setIsSending] = useState(false)
  const [isSent, setIsSent] = useState(false)
  const [error, setError] = useState<null | string>(null)
  const [isVerifying, setIsVerifying] = useState(false)
  const [passkeyBusy, setPasskeyBusy] = useState(false)
  const searchParams = useSearchParams()
  const router = useRouter()

  // Set once the user submits the email form, so a late conditional-UI
  // resolution does not navigate away from the "check your inbox" screen.
  const formSubmitted = useRef(false)

  const finishLogin = React.useCallback(() => {
    router.push(redirectPath)
    router.refresh()
  }, [router, redirectPath])

  // The token that is (or was) being verified. The link is single use and the
  // server consumes it on the first request, so the request must never be
  // repeated or cancelled half way (React StrictMode re-runs effects, and the
  // address-bar clean-up below changes `searchParams`): a cancelled response
  // would leave the user on a spinner after the server already accepted the link.
  const verifiedToken = useRef<null | string>(null)

  // Handle magic link token verification from the URL.
  useEffect(() => {
    const token = searchParams.get('token')
    if (!token || verifiedToken.current === token) {
      return
    }

    verifiedToken.current = token
    setIsVerifying(true)

    // The token is single-use and short-lived, but it does not belong in the
    // address bar, the browser history or the `Referer` of later requests.
    if (typeof window !== 'undefined') {
      window.history.replaceState(null, '', window.location.pathname)
    }

    fetch(`${apiBase}/auth/magic-link/verify`, {
      body: JSON.stringify({ token }),
      headers: { 'Content-Type': 'application/json' },
      method: 'POST',
    })
      .then(async (res) => {
        if (!res.ok) {
          const body = (await res.json()) as { error?: string }
          throw new Error(body.error || t('payloadAuthPlugin:errors.generic'))
        }
        // Success — the session cookie is set by the response.
        finishLogin()
      })
      .catch((err) => {
        setError(
          err instanceof Error && err.message ? err.message : t('payloadAuthPlugin:errors.generic'),
        )
        setIsVerifying(false)
      })
  }, [apiBase, finishLogin, searchParams, t])

  // Conditional UI (passkey autofill): start a ceremony that stays pending
  // until the user picks a passkey from the browser's autofill list. The email
  // input carries `autocomplete="username webauthn"`, which is what the browser
  // needs to offer the passkey there.
  useEffect(() => {
    if (!showPasskey) {
      return
    }

    let cancelled = false
    let started = false

    const run = async () => {
      if (!(await supportsConditionalUI())) {
        return
      }

      if (cancelled) {
        return
      }

      started = true

      try {
        await authenticateWithPasskey({ apiBase, mediation: 'conditional' })
        if (!cancelled && !formSubmitted.current) {
          finishLogin()
        }
      } catch {
        // Autofill cancellation is the normal case (the user types instead).
      }
    }

    void run()

    return () => {
      cancelled = true
      void started
    }
  }, [apiBase, finishLogin, showPasskey])

  async function handlePasskeyLogin() {
    setPasskeyBusy(true)
    setError(null)

    try {
      await authenticateWithPasskey({ apiBase, mediation: 'optional' })
      finishLogin()
    } catch (err) {
      setError(t(`payloadAuthPlugin:errors.${passkeyErrorKey(err)}`))
    } finally {
      setPasskeyBusy(false)
    }
  }

  if (isVerifying) {
    return (
      <div data-testid="admin-login-verifying" style={{ padding: '2rem 0', textAlign: 'center' }}>
        <div
          style={{
            animation: 'payload-auth-spin 0.8s linear infinite',
            border: '2px solid var(--theme-elevation-150, #e2e2e2)',
            borderRadius: '50%',
            borderTopColor: 'var(--theme-elevation-800, #333)',
            height: '1.5rem',
            margin: '0 auto 1rem',
            width: '1.5rem',
          }}
        />
        <p>{t('payloadAuthPlugin:common.loading')}</p>
        <style>{`@keyframes payload-auth-spin { to { transform: rotate(360deg) } }`}</style>
      </div>
    )
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!email) {
      return
    }

    formSubmitted.current = true
    setIsSending(true)
    setError(null)

    try {
      const res = await fetch(`${apiBase}/auth/magic-link/request`, {
        body: JSON.stringify({
          email,
          ...(context ? { applicationContext: context } : {}),
        }),
        headers: { 'Content-Type': 'application/json' },
        method: 'POST',
      })

      if (!res.ok) {
        if (res.status === 429) {
          throw new Error(t('payloadAuthPlugin:errors.tooManyRequests'))
        }
        const body = (await res.json()) as { error?: string }
        throw new Error(body.error || t('payloadAuthPlugin:errors.generic'))
      }

      setIsSent(true)
    } catch (err) {
      formSubmitted.current = false
      setError(
        err instanceof ApiError && err.status === 0 ? t('payloadAuthPlugin:errors.clientError')
        : err instanceof Error && err.message ? err.message
        : t('payloadAuthPlugin:errors.generic'),
      )
    } finally {
      setIsSending(false)
    }
  }

  if (isSent) {
    return (
      <div data-testid="admin-magic-link-sent" style={{ textAlign: 'center' }}>
        <p style={{ fontWeight: 600, marginBottom: '0.5rem' }}>
          {t('payloadAuthPlugin:magicLink.sent')}
        </p>
        <p style={{ color: 'var(--theme-elevation-500, #6B7280)', fontSize: '0.875rem' }}>
          {email}
        </p>
        <button
          className="btn btn--style-secondary btn--size-medium"
          data-testid="admin-back-to-email"
          onClick={() => {
            setIsSent(false)
            setEmail('')
            formSubmitted.current = false
          }}
          style={{ cursor: 'pointer', marginTop: '1rem' }}
          type="button"
        >
          {t('payloadAuthPlugin:common.retry')}
        </button>
      </div>
    )
  }

  return (
    <div data-testid="admin-login-form">
      <p style={{ fontWeight: 500, marginBottom: '1rem' }}>
        {t('payloadAuthPlugin:magicLink.description')}
      </p>
      {error && (
        <p
          data-testid="admin-login-error"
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
      <form onSubmit={handleSubmit}>
        <div style={{ marginBottom: '1rem' }}>
          <label
            className="field-label"
            htmlFor="admin-email"
            style={{ display: 'block', marginBottom: '0.25rem' }}
          >
            {t('payloadAuthPlugin:magicLink.emailLabel')}
          </label>
          <input
            aria-label={t('payloadAuthPlugin:magicLink.emailLabel')}
            autoComplete="username webauthn"
            className="field-type email"
            data-testid="admin-login-email"
            id="admin-email"
            name="email"
            onChange={(e) => setEmail(e.target.value)}
            placeholder={emailPlaceholder}
            required
            style={{
              border: '1px solid var(--theme-elevation-150, #e2e2e2)',
              borderRadius: '3px',
              fontSize: '1rem',
              padding: '0.5rem 0.75rem',
              width: '100%',
            }}
            type="email"
            value={email}
          />
        </div>
        <button
          className="btn btn--style-primary btn--size-large"
          data-testid="admin-login-submit"
          disabled={isSending || !email}
          style={{ cursor: 'pointer', width: '100%' }}
          type="submit"
        >
          {isSending ?
            t('payloadAuthPlugin:magicLink.submitting')
          : t('payloadAuthPlugin:magicLink.submit')}
        </button>
      </form>

      {showPasskey && (
        <div style={{ marginTop: '1rem', textAlign: 'center' }}>
          <button
            className="btn btn--style-secondary btn--size-medium"
            data-testid="admin-passkey-login"
            disabled={passkeyBusy}
            onClick={handlePasskeyLogin}
            style={{ cursor: 'pointer', width: '100%' }}
            type="button"
          >
            {t('payloadAuthPlugin:passkey.loginButton')}
          </button>
        </div>
      )}
    </div>
  )
}

export default AdminMagicLinkLogin
