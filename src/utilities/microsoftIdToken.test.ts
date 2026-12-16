import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from 'jose'
import { beforeAll, describe, expect, it } from 'vitest'

import {
  deriveOidcNonce,
  microsoftAuthorizationUrl,
  MicrosoftGuestNotAllowedError,
  microsoftTokenUrl,
  verifyMicrosoftIdToken,
} from './microsoftIdToken.js'

const TENANT = '11111111-2222-3333-4444-555555555555'
const OTHER_TENANT = '99999999-8888-7777-6666-555555555555'
const OID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
const CLIENT_ID = 'client-app-id'
const NONCE = deriveOidcNonce('browser-nonce')

let privateKey: CryptoKey
let keySet: ReturnType<typeof createLocalJWKSet>

beforeAll(async () => {
  const pair = await generateKeyPair('RS256')
  privateKey = pair.privateKey
  keySet = createLocalJWKSet({
    keys: [{ ...(await exportJWK(pair.publicKey)), alg: 'RS256', kid: 'k1', use: 'sig' }],
  })
})

async function sign(
  claims: Record<string, unknown> = {},
  opts: { alg?: 'RS256'; expiresIn?: number | string; notBefore?: number | string } = {},
) {
  const tid = (claims.tid as string | undefined) ?? TENANT
  const jwt = new SignJWT({
    name: 'Member',
    email: 'member@example.com',
    nonce: NONCE,
    oid: OID,
    tid: TENANT,
    ver: '2.0',
    ...claims,
  })
    .setProtectedHeader({ alg: opts.alg ?? 'RS256', kid: 'k1' })
    .setIssuer(
      (claims.iss as string | undefined) ?? `https://login.microsoftonline.com/${tid}/v2.0`,
    )
    .setAudience((claims.aud as string | undefined) ?? CLIENT_ID)
    .setIssuedAt()
    .setExpirationTime(opts.expiresIn ?? '5m')

  if (opts.notBefore !== undefined) {
    jwt.setNotBefore(opts.notBefore)
  }

  return jwt.sign(privateKey)
}

function verify(idToken: string, tenantId = TENANT, expectedNonce = NONCE) {
  return verifyMicrosoftIdToken({ clientId: CLIENT_ID, expectedNonce, idToken, keySet, tenantId })
}

describe('Microsoft endpoints', () => {
  it('builds the tenant-specific v2.0 authorize and token URLs', () => {
    expect(microsoftAuthorizationUrl(TENANT)).toBe(
      `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/authorize`,
    )
    expect(microsoftTokenUrl('example.onmicrosoft.com')).toBe(
      'https://login.microsoftonline.com/example.onmicrosoft.com/oauth2/v2.0/token',
    )
  })
})

describe('verifyMicrosoftIdToken', () => {
  it('accepts a valid token and keys the identity on tid + oid, not the email', async () => {
    const identity = await verify(await sign())

    expect(identity.providerId).toBe(`${TENANT}.${OID}`)
    expect(identity.email).toBe('member@example.com')
    expect(identity.name).toBe('Member')
  })

  it('rejects a token for another tenant when a tenant GUID is configured', async () => {
    await expect(verify(await sign({ tid: OTHER_TENANT }))).rejects.toThrow(/tenant/)
  })

  it('rejects a wrong audience', async () => {
    await expect(verify(await sign({ aud: 'someone-else' }))).rejects.toThrow()
  })

  it('rejects a wrong issuer (v1.0 style or another tenant)', async () => {
    await expect(
      verify(await sign({ iss: `https://sts.windows.net/${TENANT}/` })),
    ).rejects.toThrow()
    await expect(
      verify(await sign({ iss: `https://login.microsoftonline.com/${OTHER_TENANT}/v2.0` })),
    ).rejects.toThrow()
  })

  it('rejects an expired token', async () => {
    const past = Math.floor(Date.now() / 1000) - 3600
    await expect(verify(await sign({}, { expiresIn: past }))).rejects.toThrow()
  })

  it('rejects a token that is not valid yet (nbf)', async () => {
    const future = Math.floor(Date.now() / 1000) + 3600
    await expect(verify(await sign({}, { notBefore: future }))).rejects.toThrow()
  })

  it('rejects a wrong or missing nonce', async () => {
    await expect(verify(await sign({ nonce: 'other' }))).rejects.toThrow(/nonce/)
    await expect(verify(await sign({ nonce: undefined }))).rejects.toThrow(/nonce/)
  })

  it('rejects a token signed with an unknown key', async () => {
    const other = await generateKeyPair('RS256')
    const forged = await new SignJWT({ nonce: NONCE, oid: OID, tid: TENANT })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(`https://login.microsoftonline.com/${TENANT}/v2.0`)
      .setAudience(CLIENT_ID)
      .setExpirationTime('5m')
      .sign(other.privateKey)

    await expect(verify(forged)).rejects.toThrow()
  })

  it('rejects an unsigned token', async () => {
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url')
    const unsigned = `${encode({ alg: 'none' })}.${encode({
      aud: CLIENT_ID,
      exp: Math.floor(Date.now() / 1000) + 300,
      iss: `https://login.microsoftonline.com/${TENANT}/v2.0`,
      nonce: NONCE,
      oid: OID,
      tid: TENANT,
    })}.`

    await expect(verify(unsigned)).rejects.toThrow()
  })

  it('rejects a token without oid, and a personal-account token', async () => {
    await expect(verify(await sign({ oid: undefined }))).rejects.toThrow()
    await expect(
      verify(
        await sign({ tid: '9188040d-6c67-4c5b-b112-36a304b66dad' }),
        'example.onmicrosoft.com',
      ),
    ).rejects.toThrow()
  })

  describe('email trust', () => {
    it('does not trust the email of a tenant member without xms_edov', async () => {
      expect((await verify(await sign())).emailVerified).toBe(false)
      expect((await verify(await sign(), 'example.onmicrosoft.com')).emailVerified).toBe(false)
    })

    it('trusts the email only when xms_edov is exactly true', async () => {
      expect((await verify(await sign({ xms_edov: true }))).emailVerified).toBe(true)
      expect(
        (await verify(await sign({ xms_edov: true }), 'example.onmicrosoft.com')).emailVerified,
      ).toBe(true)
      expect((await verify(await sign({ xms_edov: 'true' }))).emailVerified).toBe(false)
      expect((await verify(await sign({ xms_edov: 1 }))).emailVerified).toBe(false)
    })

    it('does not trust the email of a guest even with xms_edov absent', async () => {
      const guest = await sign({ idp: 'https://sts.windows.net/other/' })
      const identity = await verifyMicrosoftIdToken({
        allowGuests: true,
        clientId: CLIENT_ID,
        expectedNonce: NONCE,
        idToken: guest,
        keySet,
        tenantId: TENANT,
      })
      expect(identity.emailVerified).toBe(false)
    })

    it('never falls back to preferred_username or upn', async () => {
      const identity = await verify(
        await sign({ email: undefined, preferred_username: 'p@example.com', upn: 'u@example.com' }),
      )
      expect(identity.email).toBeUndefined()
      expect(identity.emailVerified).toBe(false)
    })
  })

  describe('error sanitising', () => {
    it('does not expose token claims through the thrown error', async () => {
      const bad = await sign({ aud: 'another-app', email: 'secret@example.com' })
      const error = (await verify(bad).catch((e: unknown) => e)) as Error & Record<string, unknown>

      expect(error).toBeInstanceOf(Error)
      expect(error.message).toContain('ID token rejected')
      expect(error.payload).toBeUndefined()
      expect((error.cause as { payload?: unknown } | undefined)?.payload).toBeUndefined()
      expect(JSON.stringify(error)).not.toContain('secret@example.com')
      expect(error.message).not.toContain('secret@example.com')
    })
  })

  it('rejects B2B guests (acct = 1) by default and accepts them with allowGuests', async () => {
    await expect(verify(await sign({ acct: 1 }))).rejects.toThrow(/guest/)
    await expect(verify(await sign({ acct: 1 }))).rejects.toBeInstanceOf(
      MicrosoftGuestNotAllowedError,
    )
    await expect(verify(await sign({ acct: '1' }))).rejects.toBeInstanceOf(
      MicrosoftGuestNotAllowedError,
    )
    // Any acct value other than 0 is not a member: fail closed.
    await expect(verify(await sign({ acct: 2 }))).rejects.toBeInstanceOf(
      MicrosoftGuestNotAllowedError,
    )

    const identity = await verifyMicrosoftIdToken({
      allowGuests: true,
      clientId: CLIENT_ID,
      expectedNonce: NONCE,
      idToken: await sign({ acct: 1 }),
      keySet,
      tenantId: TENANT,
    })
    expect(identity.providerId).toBe(`${TENANT}.${OID}`)
  })

  it('accepts members (acct = 0) and tokens without acct', async () => {
    await expect(verify(await sign({ acct: 0 }))).resolves.toBeTruthy()
    await expect(verify(await sign())).resolves.toBeTruthy()
  })

  describe('guest detection via idp', () => {
    const allow = async (claims: Record<string, unknown>) =>
      verifyMicrosoftIdToken({
        allowGuests: true,
        clientId: CLIENT_ID,
        expectedNonce: NONCE,
        idToken: await sign(claims),
        keySet,
        tenantId: TENANT,
      })

    it('rejects an idp that names another tenant, live.com or garbage', async () => {
      for (const idp of [
        `https://sts.windows.net/${OTHER_TENANT}/`,
        `https://login.microsoftonline.com/${OTHER_TENANT}/v2.0`,
        'live.com',
        'not a url',
        `https://evil.example/${TENANT}/`,
        `http://sts.windows.net/${TENANT}/`,
      ]) {
        const error = await verify(await sign({ idp })).catch((e: unknown) => e)
        expect(error).toBeInstanceOf(MicrosoftGuestNotAllowedError)
        expect((error as MicrosoftGuestNotAllowedError).detectedBy).toBe('idp')
      }
    })

    it('rejects a foreign idp even when acct claims membership', async () => {
      await expect(verify(await sign({ acct: 0, idp: 'live.com' }))).rejects.toBeInstanceOf(
        MicrosoftGuestNotAllowedError,
      )
    })

    it('accepts an idp equal to the v2.0 issuer or the same tenant in sts form', async () => {
      const v2 = `https://login.microsoftonline.com/${TENANT}/v2.0`
      const sts = `https://sts.windows.net/${TENANT.toUpperCase()}/`

      expect((await verify(await sign({ idp: v2 }))).guestDetection).toBe('idp')
      expect((await verify(await sign({ idp: sts }))).guestDetection).toBe('idp')
    })

    it('accepts a flagged guest with allowGuests', async () => {
      await expect(allow({ idp: 'live.com' })).resolves.toBeTruthy()
    })

    it('reports idp as the method when a foreign idp decided, even if acct is present', async () => {
      expect((await allow({ idp: 'live.com' })).guestDetection).toBe('idp')
      expect((await allow({ acct: 0, idp: 'live.com' })).guestDetection).toBe('idp')
    })

    it('reports how the guest check was decided', async () => {
      expect((await verify(await sign({ acct: 0 }))).guestDetection).toBe('acct')
      expect((await verify(await sign())).guestDetection).toBe('undetermined')
    })
  })

  it('reports which claims were present, without values', async () => {
    const identity = await verify(await sign({ acct: 0, xms_edov: true }))

    expect(identity.claimPresence).toEqual({
      hasAcct: true,
      hasEmail: true,
      hasIdp: false,
      hasXmsEdov: true,
    })
  })
})
