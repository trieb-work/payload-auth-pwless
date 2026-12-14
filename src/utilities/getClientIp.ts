import type { PayloadRequest } from 'payload'

/**
 * Extracts the client IP address from the request.
 *
 * Behind a reverse proxy (Vercel, Cloudflare, nginx) the socket address is the
 * proxy's, so the forwarded headers are the only source. Header order matters:
 * the platform-specific ones are only set by the platform, while
 * `x-forwarded-for` can be appended to by a client if the edge does not
 * sanitize it — which is why the first entry is used and validated.
 */
export function getClientIp(req: PayloadRequest): string | undefined {
  const candidates = [
    req.headers?.get?.('x-vercel-forwarded-for'),
    req.headers?.get?.('cf-connecting-ip'),
    req.headers?.get?.('x-real-ip'),
    req.headers?.get?.('x-forwarded-for'),
  ]

  for (const candidate of candidates) {
    const first = candidate?.split(',')[0]?.trim()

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
 * Stable identifier for rate limiting a client that has no resolvable IP
 * (local development, misconfigured proxy). Falls back to a hash of the
 * User-Agent so the limiter still has *some* bucket instead of being off.
 */
export function getClientIdentifier(req: PayloadRequest): string {
  const ip = getClientIp(req)

  if (ip) {
    return `ip:${ip}`
  }

  const userAgent = req.headers?.get?.('user-agent') || 'unknown'

  return `ua:${userAgent}`
}
