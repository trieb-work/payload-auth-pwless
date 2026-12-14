import { randomBytes } from 'node:crypto'

/**
 * Generates a random, never-disclosed password.
 *
 * Payload hashes (and requires) a password whenever a user document is created
 * while the local email/password strategy is enabled. That is the mode this
 * plugin keeps, because Payload only registers its `local-jwt` strategy, the
 * `sessions` array field and the refresh behaviour in that mode.
 *
 * Accounts that are meant to be passwordless therefore get a 256-bit secret
 * that no human ever sees: the account can only be entered through a magic link
 * or a passkey, and an administrator can still set a password later explicitly.
 */
export function generateUnusablePassword(): string {
  return randomBytes(32).toString('hex')
}
