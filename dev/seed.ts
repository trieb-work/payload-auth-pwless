import type { Payload } from 'payload'

import { generateUnusablePassword } from '../src/utilities/passwords'

export const devUser = {
  email: 'dev@payload-auth.local',
}

/**
 * Seeds a single dev user so the dev/test app can authenticate immediately
 * (passwordless — log in via magic link or agent-login).
 *
 * The password is random and never disclosed: Payload hashes a password on
 * every user creation while the local strategy is enabled, and this plugin
 * keeps that strategy so sessions, refresh and logout stay native.
 *
 * Idempotent: skips creation when the user already exists.
 */
export const seed = async (payload: Payload): Promise<void> => {
  const existing = await payload.find({
    collection: 'users',
    limit: 1,
    where: { email: { equals: devUser.email } },
  })

  if (existing.docs.length > 0) {
    return
  }

  await payload.create({
    collection: 'users',
    data: {
      applicationContext: 'app',
      email: devUser.email,
      firstName: 'Dev',
      lastName: 'User',
      onboardingComplete: true,
      password: generateUnusablePassword(),
      role: 'admin',
    },
  })

  payload.logger.info(`[seed] Created dev user: ${devUser.email}`)
}
