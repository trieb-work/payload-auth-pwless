/**
 * Response timing helper.
 *
 * The magic link request endpoint must answer identically for existing,
 * unknown and disallowed addresses. The body is a constant, but the allowed
 * path additionally signs a token, writes a record and sends an email — which
 * takes measurably longer. Padding *both* outcomes up to a common floor removes
 * the difference as long as the mail provider is faster than the floor.
 *
 * This is a mitigation, not a proof: with a slow provider the allowed path is
 * still slower. Applications that consider address enumeration a real risk
 * should send the mail through a queue instead of in the request.
 */
export async function applyResponseFloor(startedAtMs: number, floorMs: number): Promise<void> {
  if (!Number.isFinite(floorMs) || floorMs <= 0) {
    return
  }

  const remaining = floorMs - (Date.now() - startedAtMs)

  if (remaining <= 0) {
    return
  }

  await new Promise((resolve) => {
    setTimeout(resolve, remaining)
  })
}
