import type { PayloadRequest } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types.js'

import { getRequestOrigin } from './requestOrigin.js'

export interface ResolvedWebAuthnRP {
  /** Origin passed to `verify*Response({ expectedOrigin })`. */
  origin: string
  /** The configured rpID, or a host derived from the request. */
  rpID: string
  /**
   * True when no `rpID` was configured and the value was derived from the
   * request host (or `serverURL`). Callers/operators should configure `rpID` in
   * production.
   */
  usedFallbackRpID: boolean
}

/**
 * Warning dedupe state. Keys are a fixed reason, optionally combined with a
 * sanitised, truncated request origin. The request origin comes from
 * client-controlled headers, so the number of distinct origin keys is capped:
 * anonymous callers can never grow this set or the log volume without bound,
 * while a real misconfiguration is still reported after an earlier bot hit.
 * Every occurrence is additionally logged at debug level (unbounded state, no
 * dedupe needed there).
 */
type WarnReason = 'rpid-fallback-production' | 'rpid-origin-mismatch'

const MAX_WARNED_ORIGINS = 20
const MAX_LOGGED_ORIGIN_LENGTH = 100

const warnedReasons = new Set<WarnReason>()
const warnedOrigins = new Set<string>()

/** Makes a client-controlled origin safe and short enough to log. */
function sanitizeOrigin(origin: string): string {
  // eslint-disable-next-line no-control-regex -- strip control chars (log injection)
  const cleaned = origin.replace(/[\u0000-\u001f\u007f]/g, '?')

  return cleaned.length > MAX_LOGGED_ORIGIN_LENGTH ?
      `${cleaned.slice(0, MAX_LOGGED_ORIGIN_LENGTH)}…`
    : cleaned
}

/**
 * True when `host` may be served by a credential scoped to `rpID`: WebAuthn
 * allows the rpID itself and any subdomain of it.
 */
export function isHostWithinRpID(host: string, rpID: string): boolean {
  return host === rpID || host.endsWith(`.${rpID}`)
}

function hostnameOf(origin: string): null | string {
  try {
    return new URL(origin).hostname
  } catch {
    return null
  }
}

/**
 * Resolves the WebAuthn Relying Party ID (`rpID`) and expected origin for a
 * given request.
 *
 * The **configured** `rpID` always wins. WebAuthn requires the rpID to be the
 * origin's host or a registrable suffix of it, and real deployments serve one
 * credential set from several hosts (`https://example.com` *and*
 * `https://www.example.com`). Deriving the rpID from the request host
 * would silently break every migrated passkey on `www.` when the old rpID was
 * the apex domain — the failure mode this function now prevents.
 *
 * Therefore:
 * 1. `rpID` configured → it is used as-is; the origin is the allowlisted
 *    request origin when it belongs to the rpID, otherwise the first allowed
 *    origin that does. Arguments never fall back to a *different* domain.
 * 2. no `rpID` configured (local/dev convenience) → rpID and origin are derived
 *    from the allowlisted request origin, falling back to `serverURL`. This
 *    fallback logs a warning in production.
 *
 * The origin allowlist (`allowedOrigins` + `serverURL`) is always enforced, so
 * a forged `Host`/`x-forwarded-host` header cannot bind credentials to an
 * attacker domain.
 */
export function resolveWebAuthnRP(
  req: PayloadRequest,
  options: Pick<
    ResolvedAuthPluginOptions,
    'allowedOrigins' | 'rpID' | 'rpIDExplicit' | 'serverURL'
  >,
): ResolvedWebAuthnRP {
  const allowedOrigins = [
    ...new Set(
      [...(options.allowedOrigins || []), options.serverURL].filter(
        (origin): origin is string => typeof origin === 'string' && origin.length > 0,
      ),
    ),
  ]

  const requestOrigin = getRequestOrigin(req, options.serverURL)
  const requestOriginAllowed = allowedOrigins.includes(requestOrigin)

  // A hostname that matches the configured rpID and is allowlisted: the only
  // value we may serve a ceremony for.
  const isUsableOrigin = (origin: string): boolean => {
    if (!allowedOrigins.includes(origin)) {
      return false
    }

    const host = hostnameOf(origin)

    return Boolean(host) && isHostWithinRpID(host!, options.rpID)
  }

  if (options.rpIDExplicit) {
    // The request origin when it is allowlisted *and* belongs to the rpID,
    // otherwise the canonical `serverURL`, otherwise any allowed origin served
    // under the rpID. Never a domain outside the configured allowlist.
    const fallback =
      isUsableOrigin(options.serverURL) ? options.serverURL : allowedOrigins.find(isUsableOrigin)

    const origin = isUsableOrigin(requestOrigin) ? requestOrigin : (fallback ?? options.serverURL)

    if (origin !== requestOrigin || !requestOriginAllowed) {
      const shownOrigin = sanitizeOrigin(requestOrigin)

      warn(
        req,
        'rpid-origin-mismatch',
        `WebAuthn: the rpID "${options.rpID}" does not cover the request origin ` +
          `"${shownOrigin}" (not allowlisted or not under the rpID); ` +
          `using "${origin}" instead. Add the expected origin to \`allowedOrigins\` or fix \`rpID\`.`,
        requestOrigin,
      )
    }

    return { origin, rpID: options.rpID, usedFallbackRpID: false }
  }

  const requestHost = hostnameOf(requestOrigin)

  if (requestOriginAllowed && requestHost) {
    if (process.env.NODE_ENV === 'production') {
      warn(
        req,
        'rpid-fallback-production',
        `WebAuthn: "rpID" is not configured, falling back to the request hostname ` +
          `"${requestHost}" in production. Set "rpID" (and "allowedOrigins") to the ` +
          'domain your passkeys are registered for, otherwise passkeys break as soon ' +
          'as the site is reached through another host (e.g. apex vs. www).',
      )
    }

    return { origin: requestOrigin, rpID: requestHost, usedFallbackRpID: true }
  }

  return { origin: options.serverURL, rpID: options.rpID, usedFallbackRpID: true }
}

function warn(req: PayloadRequest, reason: WarnReason, message: string, origin?: string): void {
  const logger = (
    req as {
      payload?: { logger?: { debug?: (message: string) => void; warn?: (message: string) => void } }
    }
  ).payload?.logger

  // Every occurrence stays visible at debug level.
  if (typeof logger?.debug === 'function') {
    logger.debug(message)
  }

  if (origin === undefined) {
    if (warnedReasons.has(reason)) {
      return
    }

    warnedReasons.add(reason)
  } else {
    const key = sanitizeOrigin(origin)

    if (warnedOrigins.has(key) || warnedOrigins.size >= MAX_WARNED_ORIGINS) {
      return
    }

    warnedOrigins.add(key)
  }

  if (typeof logger?.warn === 'function') {
    logger.warn(message)
    return
  }

  // No Payload instance at hand (unit tests, early init): keep the signal.
  // eslint-disable-next-line no-console -- fallback only
  console.warn(message)
}

/**
 * Startup validation: every allowed origin must be served *under* the
 * configured rpID, otherwise passkeys registered for it can never be asserted
 * (WebAuthn rejects mismatching rpIDs without a useful client-side error).
 *
 * Returns human-readable problems; the caller logs them.
 */
export function findRpIDOriginMismatches(
  options: Pick<
    ResolvedAuthPluginOptions,
    'allowedOrigins' | 'rpID' | 'rpIDExplicit' | 'serverURL'
  >,
): string[] {
  if (!options.rpIDExplicit) {
    return []
  }

  const problems: string[] = []

  for (const origin of [...new Set([options.serverURL, ...(options.allowedOrigins || [])])]) {
    const host = hostnameOf(origin)

    if (!host) {
      problems.push(`allowedOrigins contains "${origin}", which is not a valid origin URL.`)
      continue
    }

    if (!isHostWithinRpID(host, options.rpID)) {
      problems.push(
        `allowedOrigins contains "${origin}", but its host "${host}" is not the rpID ` +
          `"${options.rpID}" nor a subdomain of it. Passkeys registered for this origin ` +
          'will not verify — remove the origin or use a matching rpID.',
      )
    }
  }

  return problems
}

/**
 * Resets the warning dedupe state. Test helper only.
 */
export function resetWebAuthnWarnings(): void {
  warnedReasons.clear()
  warnedOrigins.clear()
}
