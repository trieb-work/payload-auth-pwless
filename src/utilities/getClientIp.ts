import type { PayloadRequest } from 'payload'

import { DEFAULT_CLIENT_IP_HEADERS } from '../types.js'

export interface ClientIpOptions {
  /**
   * Which entry of a comma-separated `x-forwarded-for` value to use.
   * @default 'last'
   */
  forwardedForIndex?: 'first' | 'last'
  /**
   * Headers consulted, in order of trust. Only headers that your edge or proxy
   * overwrites are trustworthy. An empty array means "trust none" — no IP is
   * resolved, and `getClientIdentifier` maps the request to the shared
   * `ip:unknown` bucket (never to a client-chosen value such as the User-Agent).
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
  const forwardedFor = 'x-forwarded-for'

  for (const header of headers) {
    const raw = req.headers?.get?.(header)

    if (!raw) {
      continue
    }

    const value =
      header.toLowerCase() === forwardedFor ?
        forwardedForIndex === 'first' ?
          raw.split(',')[0]
        : raw.split(',').at(-1)
      : raw

    const first = value?.trim()

    if (first && isPlausibleIp(first)) {
      // Drop an IPv4 `:port` so a rotating source port cannot select a fresh
      // rate limit bucket.
      return stripIpv4Port(first)
    }
  }

  return undefined
}

function stripIpv4Port(value: string): string {
  return /^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$/.test(value) ? value.split(':')[0] : value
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
 * Bucket every request without a trusted IP is counted in.
 */
export const UNKNOWN_CLIENT_IDENTIFIER = 'ip:unknown'

/**
 * Stable identifier for rate limiting a client.
 *
 * When no trusted header resolves to an IP address, **all such requests share
 * one constant bucket**. Nothing else is a safe fallback: every request header
 * (the `User-Agent` included) is chosen by the client, so keying a bucket on one
 * would hand an attacker a fresh bucket per request and switch the per-IP limit
 * off. A shared bucket is stricter for honest clients behind the same missing
 * header, which is the right failure mode — fix it by configuring
 * `rateLimit.clientIpHeaders` for the proxy in front of the app.
 */
export function getClientIdentifier(req: PayloadRequest, options: ClientIpOptions = {}): string {
  const ip = getClientIp(req, options)

  return ip ? `ip:${ip}` : UNKNOWN_CLIENT_IDENTIFIER
}
