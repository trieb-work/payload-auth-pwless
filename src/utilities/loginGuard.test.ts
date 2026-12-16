import type { PayloadRequest } from 'payload'

import { describe, expect, it } from 'vitest'

import { createMockPayload, makeRequest } from '../../tests/helpers/mockPayload.js'
import { resolveOptions } from '../types.js'
import { findUserByEmail, resolveMagicLinkUser, resolveRequestLanguage } from './loginGuard.js'

function makeReq(args: { acceptLanguage?: string; language?: string }): PayloadRequest {
  return {
    headers: new Headers(args.acceptLanguage ? { 'accept-language': args.acceptLanguage } : {}),
    i18n: args.language ? { language: args.language } : undefined,
  } as unknown as PayloadRequest
}

describe('resolveRequestLanguage', () => {
  it('prefers an explicit locale over the request', () => {
    expect(resolveRequestLanguage(makeReq({ acceptLanguage: 'en-US,en;q=0.9' }), 'de')).toBe('de')
    expect(resolveRequestLanguage(makeReq({}), 'fr-CA')).toBe('fr-ca')
  })

  it('uses the language Payload resolved for the request', () => {
    expect(resolveRequestLanguage(makeReq({ acceptLanguage: 'en-US', language: 'de-DE' }))).toBe(
      'de-de',
    )
  })

  it('falls back to Accept-Language, then English', () => {
    expect(resolveRequestLanguage(makeReq({ acceptLanguage: 'de-AT,de;q=0.9,en;q=0.8' }))).toBe(
      'de-at',
    )
    expect(resolveRequestLanguage(makeReq({}))).toBe('en')
  })

  it('ignores values that are not a language tag', () => {
    // `*` and an empty header must not reach the email templates; the built-in
    // copy is chosen from a real tag.
    expect(resolveRequestLanguage(makeReq({ acceptLanguage: '*' }))).toBe('en')
    expect(resolveRequestLanguage(makeReq({ acceptLanguage: '' }))).toBe('en')
    expect(resolveRequestLanguage(makeReq({}), ' ')).toBe('en')
  })

  it('keeps languages the plugin ships no copy for', () => {
    // The tag is not clamped to de/en: `email.messages` decides which languages
    // have copy, and everything else falls back to the English texts.
    expect(resolveRequestLanguage(makeReq({ acceptLanguage: 'fa-IR' }))).toBe('fa-ir')
  })
})

describe('Local API access (users collection with restrictive access rules)', () => {
  function setup() {
    const { payload, store } = createMockPayload({ lockedCollections: ['users'] })
    return { payload, req: makeRequest({ payload }), store }
  }

  it('finds an existing user even though the app denies reading users', async () => {
    const { payload, store } = setup()
    store.users.push({ id: 'u1', email: 'member@example.com' })

    const user = await findUserByEmail({
      email: ' Member@Example.com ',
      payload: payload as never,
      usersSlug: 'users',
    })

    expect(user?.id).toBe('u1')
  })

  it('self-registers through the Local API with overrideAccess', async () => {
    const { payload, req, store } = setup()
    const options = resolveOptions({
      access: { allowedDomains: ['example.com'] },
      magicLink: { autoCreateUsers: true },
      serverURL: 'https://example.com',
    })

    const result = await resolveMagicLinkUser({
      email: 'new@example.com',
      options,
      payload: payload as never,
      req,
    })

    expect(result.reason).toBe('created')
    expect(store.users).toHaveLength(1)
    expect(store.users[0].email).toBe('new@example.com')
  })
})
