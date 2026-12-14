import type { Payload, PayloadRequest } from 'payload'

import { asCollectionSlug } from './collectionSlug.js'

interface StoredSession {
  createdAt?: Date | string
  id?: string
}

function toSeconds(value: unknown): null | number {
  if (typeof value === 'string' || value instanceof Date) {
    const parsed = value instanceof Date ? value.getTime() : Date.parse(value)
    return Number.isFinite(parsed) ? Math.floor(parsed / 1000) : null
  }

  return null
}

/**
 * Age of a session in seconds, or `null` when it cannot be determined.
 *
 * @internal exported for tests
 */
export function sessionAgeSeconds(
  sessions: StoredSession[] | undefined,
  sid: null | string | undefined,
  nowMs: number = Date.now(),
): null | number {
  if (!Array.isArray(sessions) || !sid) {
    return null
  }

  const session = sessions.find((entry) => entry?.id === sid)
  const createdAt = session ? toSeconds(session.createdAt) : null

  if (createdAt === null) {
    return null
  }

  return Math.max(0, Math.floor(nowMs / 1000) - createdAt)
}

export interface SessionFreshness {
  /** Seconds since the session was created, when known. */
  ageSeconds: null | number
  /** True when the session is recent enough (or no limit is configured). */
  fresh: boolean
  reason: 'fresh' | 'session-too-old' | 'session-unknown'
}

/**
 * Checks that the session behind `req.user._sid` is younger than
 * `maxAgeSeconds`.
 *
 * Adding a passkey is a *persistent* privilege escalation — the credential
 * survives logout, session expiry and password changes — so it must be tied to
 * a recent authentication. Without this check a stolen session cookie (or an
 * unattended browser) could silently install an attacker-controlled passkey
 * that keeps working after the theft is noticed.
 *
 * A session that cannot be found (missing `sid`, session array cleared) is
 * treated as *not* fresh: fail closed.
 */
export async function checkSessionFreshness(args: {
  maxAgeSeconds: number
  payload: Payload
  req: PayloadRequest
  userId: number | string
  usersSlug: string
}): Promise<SessionFreshness> {
  const { maxAgeSeconds, payload, req, userId, usersSlug } = args

  if (!maxAgeSeconds || maxAgeSeconds <= 0) {
    return { ageSeconds: null, fresh: true, reason: 'fresh' }
  }

  const sid = (req.user as { _sid?: string } | null | undefined)?._sid

  if (!sid) {
    return { ageSeconds: null, fresh: false, reason: 'session-unknown' }
  }

  const storedUser = (await payload.db.findOne({
    collection: asCollectionSlug(usersSlug),
    req,
    where: { id: { equals: userId } },
  })) as { sessions?: StoredSession[] } | null

  const ageSeconds = sessionAgeSeconds(storedUser?.sessions, sid)

  if (ageSeconds === null) {
    return { ageSeconds: null, fresh: false, reason: 'session-unknown' }
  }

  if (ageSeconds > maxAgeSeconds) {
    return { ageSeconds, fresh: false, reason: 'session-too-old' }
  }

  return { ageSeconds, fresh: true, reason: 'fresh' }
}
