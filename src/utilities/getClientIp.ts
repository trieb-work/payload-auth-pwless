import type { PayloadRequest } from 'payload'

import { DEFAULT_CLIENT_IP_HEADERS, VERCEL_CLIENT_IP_HEADERS } from '../types'

/**
 * Headers that the runtime of the current environment is known to overwrite on
 * every request, and that are therefore trustworthy *there*.
 *
 * Vercel replaces `x-vercel-forwarded-for` at its edge, which is why the plugin
 * auto-detects it as a convenience when `VERCEL` is set. It does **not** mean
 * the same header is trustworthy anywhere else: a client can send
 * `x-vercel-forwarded-for` itself to any other host.
 */
export const ENVIRONMENT_TRUSTED_CLIENT_IP_HEADERS: Record<string, string[]> = {
  vercel: VERCEL_CLIENT_IP_HEADERS,
}

/**
 * Returns the configured client IP headers that nothing in this environment is
 * known to overwrite, i.e. headers a client can spoof to hand itself a fresh
 * rate limit bucket on every request.
 *
 * The checkout is deliberate: the result is `[]` (nothing to warn about) only
 * when *every* configured header is overwritten by the edge this runtime
 * provides — on Vercel, `x-vercel-forwarded-for`. Everything else, including the
 * generic `x-forwarded-for` default and any custom header, is reported, because
 * the plugin cannot see the proxy in front of the app.
 */
export function findSpoofableClientIpHeaders(
  headers: string[],
  env: Record<string, string | undefined> = process.env,
): string[] {
  const trusted = (env.VERCEL ? ENVIRONMENT_TRUSTED_CLIENT_IP_HEADERS.vercel : []) ?? []

  return headers
    .map((header) => header.toLowerCase().trim())
    .filter((header) => header.length > 0 && !trusted.includes(header))
}

export interface ClientIpOptions {
  /**
   * Which entry of a comma-separated `x-forwarded-for` value to use.
   * @default 'last'
   */
  forwardedForIndex?: 'first' | 'last'
  /**
   * Headers consulted, in order of trust. Only headers that your edge or proxy
   * overwrites are trustworthy. An empty array means "trust none" — the caller
   * then falls back to a User-Agent bucket instead of a per-request one.
   */
  headers?: string[]
}

/**
 * Extracts the client IP address from the request.
 *
 * Behind a reverse proxy (Vercel, Cloudflare, nginx) the socket address is the
 * proxy's, so forwarded headers are the only source — but every one of those
 * headers can also be sent by the client itself. Two consequences drive this
 * implementation:
 *
 * 1. The header list is configurable (`rateLimit.clientIpHeaders`) so a
 *    self-hosted deployment can opt out of headers nothing overwrites.
 * 2. For `x-forwarded-for` the entry the closest proxy appended (`'last'`) is
 *    used by default, not the client-claimed first entry — otherwise rotating
 *    `x-forwarded-for: <random>` would hand out a fresh rate limit bucket per
 *    request.
 */
export function getClientIp(
  req: PayloadRequest,
  options: ClientIpOptions = {},
): string | undefined {
  const headers = options.headers ?? DEFAULT_CLIENT_IP_HEADERS
  const forwardedForIndex = options.forwardedForIndex ?? 'last'

  for (const header of headers) {
    const raw = req.headers?.get?.(header)

    if (!raw) {
      continue
    }

    const value =
      header === 'x-forwarded-for' ?
        forwardedForIndex === 'first' ?
          raw.split(',')[0]
        : raw.split(',').at(-1)
      : raw

    const first = value?.trim()

    if (first && isPlausibleIp(first)) {
      return first
    }
  }

  return undefined
}

/**
 * Rejects header values that are not IP addresses, so a forged
 * `x-forwarded-for` cannot be used to poison rate limit keys with arbitrary
 * strings.
 */
export function isPlausibleIp(value: string): boolean {
  if (value.length > 45) {
    return false
  }

  const ipv4 = /^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$/
  const ipv6 = /^[0-9a-f:]+$/i

  if (ipv4.test(value)) {
    return value
      .split(':')[0]
      .split('.')
      .every((part) => Number(part) <= 255)
  }

  return value.includes(':') && ipv6.test(value)
}

/**
 * Stable identifier for rate limiting a client. Falls back to a hash of the
 * User-Agent when no IP can be resolved, so the limiter still has *some* bucket
 * instead of being off. The User-Agent is attacker-controlled too, which is why
 * the per-address limit exists next to the per-IP one.
 */
export function getClientIdentifier(req: PayloadRequest, options: ClientIpOptions = {}): string {
  const ip = getClientIp(req, options)

  if (ip) {
    return `ip:${ip}`
  }

  const userAgent = req.headers?.get?.('user-agent') || 'unknown'

  return `ua:${userAgent}`
}
