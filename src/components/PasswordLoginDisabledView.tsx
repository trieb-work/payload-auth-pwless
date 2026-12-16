'use client'

/**
 * Replacement for Payload's `forgot` and `create-first-user` admin views while
 * `passwordLogin.enabled` is `false`. Both would only lead to a form whose
 * submit is answered with `403`.
 */

import { Link, useConfig } from '@payloadcms/ui'
import React from 'react'

import { usePluginT } from './shared/usePluginT.js'

export interface PasswordLoginDisabledViewProps {
  /**
   * Which Payload view this replaces; selects the explanation text.
   */
  variant: 'createFirstUser' | 'forgot'
}

export function PasswordLoginDisabledView({ variant }: PasswordLoginDisabledViewProps) {
  const t = usePluginT()
  const { config } = useConfig()
  const adminRoute = config.routes.admin
  const loginRoute = config.admin.routes.login

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--base)' }}>
      <h1 style={{ margin: 0 }}>{t('payloadAuthPlugin:passwordLoginDisabled.heading')}</h1>
      <p style={{ margin: 0 }}>
        {t(
          variant === 'forgot' ?
            'payloadAuthPlugin:passwordLoginDisabled.forgotBody'
          : 'payloadAuthPlugin:passwordLoginDisabled.createFirstUserBody',
        )}
      </p>
      <Link href={`${adminRoute === '/' ? '' : adminRoute}${loginRoute}`} prefetch={false}>
        {t('payloadAuthPlugin:passwordLoginDisabled.backToLogin')}
      </Link>
    </div>
  )
}
