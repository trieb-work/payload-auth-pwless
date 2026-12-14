import type { Payload, PayloadRequest } from 'payload'

import type { ResolvedAuthPluginOptions } from '../types'

import { MAGIC_LINK_TOKEN_MAX_LIFETIME_MULTIPLIER } from '../types'
import { asLoosePayload, type LooseDoc } from './loosePayload'

/**
 * Validity of a magic link, and the (longer) lifetime of the signed JWT that
 * carries it. The database record is the authoritative gate — see
 * `signMagicLinkToken`.
 */
export function magicLinkTokenLifetime(options: ResolvedAuthPluginOptions): {
  maxLifetimeSeconds: number
  validitySeconds: number
} {
  const validitySeconds = options.tokens.magicLinkValidity

  return {
    maxLifetimeSeconds: validitySeconds * MAGIC_LINK_TOKEN_MAX_LIFETIME_MULTIPLIER,
    validitySeconds,
  }
}

function toTime(value: unknown): null | number {
  if (typeof value !== 'string' && !(value instanceof Date)) {
    return null
  }

  const parsed = value instanceof Date ? value.getTime() : Date.parse(value)

  return Number.isFinite(parsed) ? parsed : null
}

/**
 * Keeps the newest link that was actually emailed alive.
 *
 * Mitigation for a targeted denial of service: an attacker who repeatedly
 * requests links for someone else's address exhausts the per-address send
 * budget, so no *new* mail is delivered. Because the previous link is still in
 * the victim's inbox, extending its stored `expiresAt` (bounded by
 * `createdAt + maxLifetimeSeconds`, so a link can never be kept alive
 * indefinitely) keeps the victim able to log in.
 *
 * Returns `true` when a pending token was found (and refreshed or already
 * valid).
 */
export async function refreshNewestPendingMagicLink(args: {
  collection: string
  email: string
  options: ResolvedAuthPluginOptions
  payload: Payload
  req?: PayloadRequest
}): Promise<boolean> {
  const { collection, email, options, payload, req } = args
  const { maxLifetimeSeconds, validitySeconds } = magicLinkTokenLifetime(options)
  const now = Date.now()

  let pending: LooseDoc[] = []

  try {
    const result = await asLoosePayload(payload).find({
      collection,
      depth: 0,
      limit: 25,
      where: {
        and: [{ email: { equals: email } }, { consumedAt: { exists: false } }],
      },
    })

    pending = result.docs
  } catch (error) {
    payload.logger.error({ err: error }, 'Failed to look up pending magic link tokens')
    return false
  }

  const newest = pending
    .map((doc) => ({ createdAt: toTime(doc.createdAt) ?? 0, doc }))
    .sort((a, b) => b.createdAt - a.createdAt)[0]

  if (!newest) {
    return false
  }

  const { doc } = newest
  const createdAt = newest.createdAt || now
  const maxExpiry = createdAt + maxLifetimeSeconds * 1000
  const targetExpiry = Math.min(maxExpiry, now + validitySeconds * 1000)

  if (targetExpiry <= now) {
    // The link has already outlived its maximum lifetime.
    return false
  }

  const currentExpiry = toTime(doc.expiresAt)

  if (currentExpiry !== null && currentExpiry >= targetExpiry) {
    return true
  }

  try {
    await payload.db.updateOne({
      id: doc.id,
      collection,
      data: { expiresAt: new Date(targetExpiry).toISOString() },
      req,
      returning: false,
    } as never)

    payload.logger.info(
      { userId: doc.user },
      'Magic link request rate limited — refreshed the pending link instead of sending a new one',
    )

    return true
  } catch (error) {
    payload.logger.error({ err: error }, 'Failed to refresh the pending magic link token')
    return false
  }
}
