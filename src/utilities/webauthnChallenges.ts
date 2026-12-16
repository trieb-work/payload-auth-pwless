import type { Payload, PayloadRequest } from 'payload'

import { asLoosePayload } from './loosePayload.js'

export type ChallengeType = 'authentication' | 'registration'

export interface ChallengeRecord {
  challenge: string
  consumedAt?: null | string
  expiresAt: string
  id: number | string
  type: ChallengeType
  user?: null | number | string
}

/**
 * Persists a WebAuthn challenge server-side.
 *
 * v0.2.0 kept the challenge inside a signed JWT, which made it replayable for
 * the whole token lifetime: nothing recorded that a challenge had already been
 * used. Storing it in a collection lets us expire it independently *and* mark it
 * consumed atomically.
 */
export async function createChallenge(args: {
  challenge: string
  collection: string
  payload: Payload
  req?: PayloadRequest
  ttlSeconds: number
  type: ChallengeType
  userId?: number | string
}): Promise<ChallengeRecord> {
  const { type, challenge, collection, payload, req, ttlSeconds, userId } = args

  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString()

  const record = await asLoosePayload(payload).create({
    collection,
    data: {
      type,
      challenge,
      expiresAt,
      ...(userId === undefined ? {} : { user: userId }),
    },
    // The challenge collection denies all request-level access; the plugin is
    // the only writer. Explicit rather than relying on the Local API default.
    overrideAccess: true,
    req,
  })

  return record as unknown as ChallengeRecord
}

/**
 * Atomically consumes a challenge.
 *
 * The conditional update only matches a challenge that is unexpired, unconsumed,
 * of the expected type and — for registration — owned by the requesting user.
 * Two concurrent verification attempts therefore cannot both succeed with the
 * same attestation/assertion.
 */
export async function consumeChallenge(args: {
  collection: string
  id: null | number | string | undefined
  payload: Payload
  req?: PayloadRequest
  type: ChallengeType
  userId?: number | string
}): Promise<ChallengeRecord | null> {
  const { id, type, collection, payload, req, userId } = args

  if (id === undefined || id === null || id === '') {
    return null
  }

  const conditions: Record<string, unknown>[] = [
    { id: { equals: id } },
    { type: { equals: type } },
    { consumedAt: { exists: false } },
    { expiresAt: { greater_than: new Date().toISOString() } },
  ]

  if (userId !== undefined) {
    conditions.push({ user: { equals: userId } })
  }

  const updated = await payload.db.updateOne({
    collection: collection as never,
    data: { consumedAt: new Date().toISOString() },
    req,
    where: { and: conditions } as never,
  })

  return (updated as unknown as ChallengeRecord | null) ?? null
}

/**
 * Deletes a challenge by id (used after a failed ceremony).
 */
export async function deleteChallenge(args: {
  collection: string
  id: null | number | string | undefined
  payload: Payload
  req?: PayloadRequest
}): Promise<void> {
  const { id, collection, payload, req } = args

  if (id === undefined || id === null || id === '') {
    return
  }

  try {
    await payload.delete({
      id,
      collection: collection as never,
      overrideAccess: true,
      req,
    })
  } catch {
    // Best effort: an undeleted challenge is short-lived and single-use anyway.
  }
}

/** Normalizes a database number/string id for log output. */
export function challengeIdPreview(doc: ChallengeRecord | null): string | undefined {
  if (!doc) {
    return undefined
  }
  return `${String(doc.id)}:${(doc.type ?? 'unknown') as string}`
}
