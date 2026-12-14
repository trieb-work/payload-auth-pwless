'use client'

/**
 * Hides Payload's email + password form on the admin login view.
 *
 * Payload renders the form (and its "Forgot password?" link) whenever the users
 * collection keeps its local strategy, which this plugin needs for native
 * sessions. While `passwordLogin.enabled` is `false` those endpoints answer
 * `403`, so the plugin injects this component into `admin.components.beforeLogin`
 * to remove the dead form. It renders a stylesheet during server rendering, so
 * the form never flashes.
 *
 * The selector targets `.login__form`, the class of Payload's login form. If a
 * future Payload release renames it the form simply becomes visible again —
 * the server-side `403` still applies.
 */

import React from 'react'

export function PasswordLoginDisabled() {
  return <style>{'.login__form{display:none !important;}'}</style>
}
