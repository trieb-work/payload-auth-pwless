import type { PayloadRequest } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types.js'

/**
 * Extracts the origin the client *claims* to be on, from proxy/host headers.
 *
 * NEVER use this to build a link or a redirect target: `Host` and
 * `X-Forwarded-Host` are attacker-controlled outside of a sanitizing edge. Use
 * `resolveTrustedOrigin` for anything that ends up in an email, a cookie or a
 * `Location` header.
 */
export function getRequestOrigin(req: PayloadRequest, fallbackServerURL?: string): string {
  const protocol =
    req.headers?.get?.('x-forwarded-proto') || (req.url?.startsWith('https') ? 'https' : 'http')

  const host =
    req.headers?.get?.('x-forwarded-host') ||
    req.headers?.get?.('host') ||
    (fallbackServerURL ? new URL(fallbackServerURL).host : 'localhost')

  return `${protocol}://${host}`
}

/**
 * Resolves the origin to use for links and redirects, but only from an
 * allowlist.
 *
 * v0.2.0 built the magic link URL (and the OAuth redirect) from the request's
 * `Host`/`X-Forwarded-Host` headers. Anyone who could send a request with a
 * forged host header could therefore make the server email a login link
 * pointing at their own domain. Here the candidate origin is only honoured when
 * it appears in `allowedOrigins` (or equals `serverURL`); otherwise the
 * configured `serverURL` wins.
 */
export function resolveTrustedOrigin(
  req: PayloadRequest,
  options: Pick<ResolvedAuthPluginOptions, 'allowedOrigins' | 'serverURL'>,
): string {
  const candidate = getRequestOrigin(req, options.serverURL)

  const allowed = new Set(
    [...(options.allowedOrigins || []), options.serverURL].filter(
      (origin): origin is string => typeof origin === 'string' && origin.length > 0,
    ),
  )

  return allowed.has(candidate) ? candidate : options.serverURL
}

/**
 * Returns the login path the magic link should point to.
 *
 * Resolution order:
 * 1. `magicLink.getLoginPath` callback (full control, e.g. host-based routing)
 * 2. `contexts.<context>.loginPath`
 * 3. `/login`
 */
export function getLoginPath(
  options: ResolvedAuthPluginOptions,
  context: string | undefined,
  requestHost: null | string | undefined,
): string {
  if (options.magicLink.getLoginPath) {
    const path = options.magicLink.getLoginPath({ context, host: requestHost })
    return isSafeRedirectPath(path) ? path : '/login'
  }

  if (context && options.contexts[context]?.loginPath) {
    return options.contexts[context].loginPath
  }

  return '/login'
}

/**
 * Resolves the frontend onboarding path, or `undefined` when no onboarding
 * UI is configured (in which case post-login redirects honor `returnUrl`).
 */
export function getOnboardingPath(
  options: ResolvedAuthPluginOptions,
  context: string | undefined,
  requestHost: null | string | undefined,
): string | undefined {
  if (typeof options.onboardingPath === 'function') {
    return options.onboardingPath({ context, host: requestHost })
  }
  return options.onboardingPath
}

/**
 * Guards against open-redirect attacks in `returnUrl`-style query params.
 * Only allows same-origin, path-relative redirects: must start with a
 * single `/` and must not be protocol-relative (`//host/...`) or contain a
 * backslash (some browsers treat `/\evil.com` as protocol-relative).
 *
 * Control characters are rejected as well: browsers *strip* tab/CR/LF from a
 * URL, so `/\t/evil.com` would otherwise be parsed as `//evil.com` and leave
 * the site.
 */
export function isSafeRedirectPath(path: string): boolean {
  // eslint-disable-next-line no-control-regex -- rejecting control characters is the point
  if (/[\u0000-\u001f\u007f]/.test(path)) {
    return false
  }

  return path.startsWith('/') && !path.startsWith('//') && !path.includes('\\')
}

/**
 * Builds the magic link URL from the trusted origin only.
 */
export function buildMagicLinkUrl(args: {
  context?: string
  options: ResolvedAuthPluginOptions
  req: PayloadRequest
  token: string
}): string {
  const { context, options, req, token } = args

  const origin = resolveTrustedOrigin(req, options)
  const host = safeHostname(origin)
  const loginPath = getLoginPath(options, context, host)

  return `${origin}${loginPath}?token=${encodeURIComponent(token)}`
}

function safeHostname(origin: string): null | string {
  try {
    return new URL(origin).hostname
  } catch {
    return null
  }
}
