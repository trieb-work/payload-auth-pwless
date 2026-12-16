import type { PayloadRequest } from 'payload'

import { generateCookie, parseCookies } from 'payload/shared'

import { CHALLENGE_COOKIE_NAME, challengeCookiePath } from '../types.js'

/**
 * The WebAuthn challenge is bound to the browser that requested it through a
 * short-lived, HttpOnly cookie holding the challenge document id. A challenge
 * id alone is not a bearer capability (the challenge value itself is verified
 * by SimpleWebAuthn and is single-use), but binding it to the browser removes
 * the remaining cross-browser replay window entirely.
 */
export function buildChallengeCookie(args: {
  apiRoute: string
  id: number | string
  maxAgeSeconds: number
  secure: boolean
}): string {
  return generateCookie({
    name: CHALLENGE_COOKIE_NAME,
    httpOnly: true,
    maxAge: args.maxAgeSeconds,
    path: challengeCookiePath(args.apiRoute),
    returnCookieAsObject: false,
    sameSite: 'Strict',
    secure: args.secure,
    value: String(args.id),
  }) as string
}

/**
 * Expires the challenge cookie once a ceremony has finished (or failed).
 */
export function buildExpiredChallengeCookie(secure: boolean, apiRoute: string): string {
  return generateCookie({
    name: CHALLENGE_COOKIE_NAME,
    expires: new Date(0),
    httpOnly: true,
    path: challengeCookiePath(apiRoute),
    returnCookieAsObject: false,
    sameSite: 'Strict',
    secure,
    value: '',
  }) as string
}

export function getRequestCookie(req: PayloadRequest, name: string): string | undefined {
  return parseCookies(req.headers).get(name)
}

/**
 * Defence-in-depth CSRF check for the state-changing passkey endpoints.
 *
 * Payload already refuses cookie-authenticated requests whose `Origin` is not
 * in its `csrf` allowlist. This check additionally pins the request to the
 * configured WebAuthn origins and falls back to `Sec-Fetch-Site` for clients
 * that do not send an `Origin` header.
 */
export function isTrustedOrigin(req: PayloadRequest, allowedOrigins: string[]): boolean {
  const origin = req.headers.get('origin')

  if (origin) {
    return allowedOrigins.includes(origin)
  }

  const fetchSite = req.headers.get('sec-fetch-site')

  if (fetchSite) {
    return fetchSite === 'same-origin' || fetchSite === 'same-site' || fetchSite === 'none'
  }

  const referer = req.headers.get('referer')

  if (referer) {
    try {
      return allowedOrigins.includes(new URL(referer).origin)
    } catch {
      return false
    }
  }

  // No origin information at all (CLI clients, server-to-server calls in
  // tests). Cookie-authenticated browser requests always carry `Origin` or
  // `Sec-Fetch-Site`, so this cannot be reached by a cross-site request.
  return true
}

/**
 * Builds a JSON response for the auth endpoints. All of them are per-request
 * and must not be cached by a proxy or the browser.
 */
export function authJson(
  body: Record<string, unknown>,
  args: { cookies?: string[]; headers?: Record<string, string>; status?: number } = {},
): Response {
  const headers = new Headers({
    'Cache-Control': 'no-store',
    'Content-Type': 'application/json',
    ...args.headers,
  })

  for (const cookie of args.cookies ?? []) {
    headers.append('Set-Cookie', cookie)
  }

  return new Response(JSON.stringify(body), { headers, status: args.status ?? 200 })
}
