# @trieb.work/payload-auth-pwless

Passwordless authentication for [Payload CMS](https://payloadcms.com) 3.x.

**Passkeys (WebAuthn)** · **magic link login** · optional **OAuth** ·
**Payload-native sessions** · **German/English admin UI and emails**

No third-party auth service, no password required — and no auth logic that
fights Payload's own. Sessions created by this plugin are byte-for-byte the
sessions Payload's built-in login creates, so `/api/users/me`, refresh, logout
and access control behave exactly as documented by Payload.

```bash
pnpm add @trieb.work/payload-auth-pwless
```

---

## Features

- **Passkeys (WebAuthn, `@simplewebauthn/server` v13)**
  - Registration bound to the authenticated session user (never to a
    client-supplied user id).
  - Usernameless login (discoverable credentials) and conditional UI / autofill
    (`mediation: 'conditional'`).
  - Server-side, single-use challenges with an atomic `consumedAt` update, an
    HttpOnly challenge cookie and a MongoDB TTL index.
  - Clone detection via signature counters, `userHandle` binding,
    `userVerification: 'required'` by default.
  - Management UI in the admin panel: list, rename, add, remove your own
    passkeys.
- **Magic link login**
  - One-time, short-lived (15 min by default) tokens, stored **hashed**
    (SHA-256) — a database dump never yields a working login link.
  - Identical responses whether an address exists, is allowed or not: no account
    enumeration.
  - Role and email-domain allowlists; existing users only unless you explicitly
    enable self-registration.
- **Database-backed rate limiting** (TTL collection, atomic counters) for magic
  link requests (per address **and** per IP), magic link verification, passkey
  challenges and passkey logins. Shared across every serverless instance.
- **Payload-native sessions** — same secret, `tokenExpiration`, `sessions`
  array, `payload-token` cookie attributes, `/api/users/refresh-token`, logout
  and "sign out everywhere".
- **Branded transactional emails** — responsive HTML with inline CSS, plain-text
  alternative, German + English, logo/primary colour/product name/footer
  configurable, sent through `payload.sendEmail` (works with any email adapter).
- **German and English admin UI** through Payload's own i18n mechanism,
  overridable per app.
- **Optional OAuth** (Google, Facebook) with PKCE, a browser-bound `state`
  cookie and no automatic account creation.

---

## Quick start

```ts
// payload.config.ts
import { authPlugin } from '@trieb.work/payload-auth-pwless'

export default buildConfig({
  admin: {
    // Keeps an admin session alive across requests (Payload refreshes the
    // token in the background for as long as the tab is open).
    autoRefresh: true,
  },
  collections: [
    {
      slug: 'users',
      auth: true,
      fields: [
        { name: 'name', type: 'text' },
        {
          name: 'role',
          type: 'select',
          defaultValue: 'editor',
          options: [
            { label: 'Admin', value: 'admin' },
            { label: 'Editor', value: 'editor' },
          ],
          saveToJWT: true,
        },
      ],
    },
  ],
  plugins: [
    // Register the plugin last so it can extend the users collection.
    authPlugin({
      access: { allowedRoles: ['admin', 'editor'] },
      rpID: 'example.com',
      rpName: 'My App',
      serverURL: process.env.NEXT_PUBLIC_SERVER_URL,
    }),
  ],
})
```

Environment:

| Variable                 | Purpose                                                                                                 |
| ------------------------ | ------------------------------------------------------------------------------------------------------- |
| `PAYLOAD_SECRET`         | Required. Session signing (Payload derives the actual key as `sha256(PAYLOAD_SECRET).hex.slice(0,32)`). |
| `NEXT_PUBLIC_SERVER_URL` | Fallback for `serverURL` — used for magic link URLs, OAuth redirects and the WebAuthn origin allowlist. |
| `EMAIL_FROM_ADDRESS`     | Fallback for `email.from`, e.g. `Login <login@example.com>`.                                            |

### Example: Vercel deployment

```ts
// payload.config.ts
authPlugin({
  // REQUIRED in production — the plugin throws without it.
  serverURL: 'https://www.example.com',
  // Keep the WebAuthn rpID stable and let it cover apex + www. The configured
  // value wins over the request host; every origin below must live under it.
  allowedOrigins: ['https://example.com', 'https://www.example.com'],
  rpID: 'example.com',
  rpName: 'Example GmbH',
  access: {
    // Staff-only login. `roles` is a relationship -> depth: 1 populated docs.
    allowedRoles: ['admin', 'editor'],
    roleFields: ['roles'],
  },
  // Vercel overwrites this header, so it cannot be rotated by a client.
  // (Auto-detected on Vercel — shown here for explicitness.)
  rateLimit: { clientIpHeaders: ['x-vercel-forwarded-for'] },
  enableOAuth: false,
  enableAgentLogin: false,
  magicLink: { autoCreateUsers: false },
})
```

Environment on Vercel: `PAYLOAD_SECRET`, `NEXT_PUBLIC_SERVER_URL` (same value as
`serverURL`), `EMAIL_FROM_ADDRESS` plus the credentials of your email adapter.

Then, for a staff account:

1. Create the user in the admin panel (Payload requires a password here because
   its local strategy stays enabled — see _Security model_ below). Use
   `generateUnusablePassword()` if you want a passwordless account.
2. The user opens `/admin/login`, enters their email and receives a login link.
3. After the first login the plugin offers to store a passkey for that device.
4. From then on: one tap, Face ID / Touch ID / Windows Hello.

---

## Options

| Option                                      | Default                  | Description                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------------------- | ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `serverURL`                                 | `NEXT_PUBLIC_SERVER_URL` | Application URL. Used for links, OAuth callbacks and as the fallback WebAuthn origin.                                                                                                                                                                                                                                                                                                              |
| `allowedOrigins`                            | `[serverURL]`            | Additional origins allowed for WebAuthn ceremonies and link building. A request host that is not listed falls back to `serverURL` — a forged `Host` header cannot redirect a login link.                                                                                                                                                                                                           |
| `rpID`                                      | hostname of `serverURL`  | WebAuthn relying-party ID. **A configured `rpID` wins over the request host**: ceremonies are only served for an origin whose host is the rpID or a subdomain of it (so `rpID: 'example.com'` accepts `example.com` _and_ `www.example.com`). Without it the rpID is derived from the allowlisted request origin (logged as a warning in production). **Never change it after credentials exist.** |
| `magicLink.minResponseMs`                   | `1200`                   | Response floor for the magic link request endpoint. The allowed path additionally sends an email and is measurably slower than the rejected one. Default is above the 300–1500 ms a transactional provider needs; set `0` to disable.                                                                                                                                                              |
| `rpName`                                    | `'Payload'`              | Name shown by the authenticator. Doubles as the default email product name.                                                                                                                                                                                                                                                                                                                        |
| `usersCollectionSlug`                       | `'users'`                | Users collection to extend.                                                                                                                                                                                                                                                                                                                                                                        |
| `webauthnCollectionSlug`                    | `'webauthn-credentials'` | Credentials collection.                                                                                                                                                                                                                                                                                                                                                                            |
| `challengesCollectionSlug`                  | `'webauthn-challenges'`  | Challenge collection (TTL).                                                                                                                                                                                                                                                                                                                                                                        |
| `magicLinkTokensCollectionSlug`             | `'magic-link-tokens'`    | Hashed magic link token collection (TTL).                                                                                                                                                                                                                                                                                                                                                          |
| `rateLimitCollectionSlug`                   | `'auth-rate-limits'`     | Rate limit counter collection (TTL).                                                                                                                                                                                                                                                                                                                                                               |
| `enableMagicLink`                           | `true`                   | Register the magic link endpoints and the admin login form.                                                                                                                                                                                                                                                                                                                                        |
| `enableWebAuthn`                            | `true`                   | Register the passkey endpoints and UI.                                                                                                                                                                                                                                                                                                                                                             |
| `enableOAuth`                               | **`false`**              | Register the OAuth endpoints.                                                                                                                                                                                                                                                                                                                                                                      |
| `enableOnboarding`                          | `true`                   | Register `first/lastName` + `onboardingComplete` fields and `/api/auth/onboarding`.                                                                                                                                                                                                                                                                                                                |
| `enableAgentLogin`                          | `false`                  | **Dev/CI only.** Registers `/api/auth/agent-login` (localhost + shared secret). Never enable in production.                                                                                                                                                                                                                                                                                        |
| `adminUI`                                   | `{ enabled: true }`      | `enabled`, `context`, `redirectPath`, `oauthProviders`, `passkeyManagementField`.                                                                                                                                                                                                                                                                                                                  |
| `cookies.secure`                            | derived from `serverURL` | Force the `Secure` attribute on the auth cookie. Derived from the URL scheme, **not** from `NODE_ENV` — `next start` forces `NODE_ENV=production` even on plain-http localhost.                                                                                                                                                                                                                    |
| `tokens.accessTokenLifetime`                | `7200` (2 h)             | Payload's `auth.tokenExpiration`: the JWT lifetime and the session entry lifetime. Raise it (e.g. `90 * 24 * 60 * 60`) together with `admin.autoRefresh: true` for long-lived sessions.                                                                                                                                                                                                            |
| `tokens.magicLinkValidity`                  | `900` (15 min)           | Magic link validity.                                                                                                                                                                                                                                                                                                                                                                               |
| `rateLimit.clientIpHeaders`                 | Vercel-aware, see below  | Headers the client IP is read from, in order of trust. Defaults to `['x-vercel-forwarded-for']` on Vercel and `['x-forwarded-for']` (right-most entry) elsewhere. Set to `[]` when nothing in front of your app overwrites them.                                                                                                                                                                   |
| `access.isAllowed`                          | –                        | Async rule (`({ user, req, method }) => boolean`) enforced on **every** session-issuing path. See _Access control_.                                                                                                                                                                                                                                                                                |
| `access.allowedRoles`                       | `[]`                     | Roles that may log in (`roleFields`). Empty = no role restriction.                                                                                                                                                                                                                                                                                                                                 |
| `access.roleFields`                         | `['role']`               | Field(s) holding the role(s). Supports selects, `hasMany` selects, relationship ids and populated relationship documents.                                                                                                                                                                                                                                                                          |
| `access.resolveRoles`                       | built-in                 | Custom role resolver `({ user, payload, req, method, email }) => string[]` for relationships that are not populated.                                                                                                                                                                                                                                                                               |
| `access.allowedDomains`                     | `[]`                     | Email domains allowed to log in. Empty = every domain.                                                                                                                                                                                                                                                                                                                                             |
| `access.allowAllExistingUsers`              | **`false`**              | Explicit opt-in for "every existing user of the users collection may log in". Without it, and without any other rule, **every login is denied**.                                                                                                                                                                                                                                                   |
| `access.revokeSessionsOnAccessChange`       | `true`                   | Clear a user's `sessions` when their roles, email or application context change.                                                                                                                                                                                                                                                                                                                   |
| `accountLockout.blockPasswordlessLogins`    | **`false`**              | Let Payload's password-failure lock (`maxLoginAttempts`/`lockTime`) block passkey/magic link/OAuth logins too. Off: an attacker cannot lock an account out of every login path.                                                                                                                                                                                                                    |
| `webauthn.registrationMaxSessionAgeSeconds` | `600`                    | A passkey is permanent, so adding one requires a session younger than this (step-up). `0` disables the check; the API answers `401 { code: 'reauth_required' }`.                                                                                                                                                                                                                                   |
| `agentLogin.userData`                       | –                        | Extra field values for the auto-created agent user (e.g. the role your access rule requires).                                                                                                                                                                                                                                                                                                      |
| `rateLimit.forwardedForIndex`               | `'last'`                 | Which entry of a comma-separated `x-forwarded-for` is used: the one the closest proxy appended (`'last'`, safe) or the client-claimed first one (`'first'`).                                                                                                                                                                                                                                       |
| `contexts`                                  | `{}`                     | Optional application contexts (`loginPath`, per-context `email` overrides).                                                                                                                                                                                                                                                                                                                        |
| `defaultContext`                            | first context            | Context assigned to auto-created users.                                                                                                                                                                                                                                                                                                                                                            |

### Access control

Rules are enforced on **every** path that issues a session: magic link request
_and_ verify, passkey login, passkey registration, OAuth, Payload's own
email+password login, password reset and token refresh.

```ts
access: {
  // 1. the general rule — async, gets the full request context
  isAllowed: async ({ user, req, method }) => user?.status === 'active',

  // 2. convenience helpers built on top (all of them only ever *narrow*)
  allowedRoles: ['admin', 'editor'],
  allowedDomains: ['example.com'],

  // 3. which fields hold the roles, and how to read them
  roleFields: ['role'],              // or ['role', 'roles']
  resolveRoles: undefined,           // built-in resolver is usually enough
}
```

`method` is one of `magic-link-request`, `magic-link-verify`, `oauth`,
`passkey-login`, `passkey-register`, `password-login`, `password-reset`,
`refresh`, `agent-login` or `unknown`, so a rule can treat flows differently:

```ts
access: {
  isAllowed: async ({ user, method }) => {
    if (method === 'passkey-login') return Boolean(user?.passkeysEnabled)
    return user?.role === 'admin'
  },
}
```

#### Secure default: no rule means no login

If none of `isAllowed`, `allowedRoles` and `allowedDomains` is configured, the
plugin **denies every login** and logs a loud startup error naming the options
above. Setting `allowAllExistingUsers: true` restores the v0.2.0 behaviour ("any
account in the users collection may log in") and is only safe when the
collection itself is your allowlist:

```ts
access: {
  allowAllExistingUsers: true
} // deliberate opt-in
```

A rule that fails never reveals anything: the caller gets the same generic
response as for an unknown address, and no account is ever created because a
role check failed (a prospective self-registered account has no roles, so
`allowedRoles` denies it by design).

#### Relationship roles (Sparrer-style `users.roles` → `roles`)

Roles are often a relationship instead of a select. The built-in resolver
understands populated documents (it matches the document's `slug`, `name`,
`role`, `value`, `title` **and** its id) as well as bare relationship ids:

```ts
// users.roles: relationship hasMany, relationTo: 'roles'
// roles: { name: 'Administrator', slug: 'admin' }
access: {
  allowedRoles: ['admin'],     // matches roles.slug (or the role document id)
  roleFields: ['roles'],
}
```

Users are read with `depth: 1` before the rules run — including from Payload's
own login and password-reset operations, which hand the hook a document with
**raw** relationship ids. If your relationship is not populated (e.g. a
non-default depth, or roles stored in a separate collection behind an id), give
the resolver the last word:

```ts
access: {
  allowedRoles: ['admin'],
  roleFields: ['roles'],
  resolveRoles: async ({ user, payload }) => {
    const ids = (user.roles ?? []).map((entry) =>
      typeof entry === 'string' ? entry : String((entry as { id: string }).id),
    )
    if (ids.length === 0) return []
    const { docs } = await payload.find({
      collection: 'roles',
      depth: 0,
      limit: 100,
      where: { id: { in: ids } },
    })
    return docs.map((role) => String((role as { slug: string }).slug))
  },
}
```

A resolver that throws yields no roles (deny) and logs an error.

### Magic link

```ts
magicLink: {
  autoCreateUsers: false,        // default — see below
  allowUser: async ({ user, email }) => Boolean(user),   // additional guard
  getLoginPath: ({ context, host }) => '/admin/login',   // where the link points
}
```

> **`autoCreateUsers` is the single most dangerous option.** Turning it on makes
> the login form a sign-up form. Combined with a users collection that assigns a
> role by default, _anyone who types their email address can reach the admin
> panel_. Leave it off unless self-registration is exactly what you want.

### Passkeys

```ts
webauthn: {
  canManageUser: (reqUser, targetUserId) => reqUser.role === 'admin', // support tooling
  maxPerUser: 20,
  promptAfterLogin: true,        // "add a passkey for this device?" prompt
  promptReminderDays: 30,        // how long a dismissal is remembered
  registrationMaxSessionAgeSeconds: 600, // step-up: recent authentication required
  userVerification: 'required',  // 'required' | 'preferred'
}
```

**Registration requires a recent authentication.** A passkey is a permanent
credential — it survives logout and session expiry — so
`/api/auth/webauthn/register-options` and `-verify` refuse a session older than
`registrationMaxSessionAgeSeconds` (default 10 minutes) with
`401 { code: 'reauth_required' }`. A stolen session cookie can therefore not be
turned into permanent access; the user has to authenticate again. The shipped
components handle this automatically.

### Rate limiting

```ts
rateLimit: {
  enabled: true,
  magicLinkRequestPerEmail: { max: 3, windowSeconds: 900 },
  magicLinkRequestPerIp:    { max: 10, windowSeconds: 900 },
  magicLinkVerifyPerIp:     { max: 30, windowSeconds: 900 },
  passkeyOptionsPerIp:      { max: 60, windowSeconds: 60 },
  passkeyAuthenticatePerIp: { max: 30, windowSeconds: 60 },
  passkeyRegisterPerUser:   { max: 10, windowSeconds: 3600 },
}
```

Counters live in a collection with a MongoDB TTL index and are incremented with
a single atomic `findOneAndUpdate`, so the limit is identical on every
serverless instance. Identifiers are hashed before they are stored.

**Per-address limits only count requests that would send a link.** An attacker
cannot exhaust the budget of an unknown or disallowed address, and hitting the
budget never answers `429` — that would tell the attacker whether an address
exists. Instead the reply stays generic, no new mail goes out, and the link that
was delivered last keeps working (its stored expiry is refreshed, up to four
times the configured validity). The per-IP rule stays the hard backstop and is
the only magic link limit that answers `429`.

### Emails

```ts
email: {
  from: 'Login <login@example.com>',
  subject: 'Your login link',            // optional, overrides the localized default
  notifyOnPasskeyAdded: true,            // "new passkey added" security notification
  branding: {
    productName: 'Example GmbH',
    primaryColor: '#0f62fe',
    logoUrl: 'https://cdn.example.com/logo.png',
    footerText: 'Example GmbH · Musterstraße 1 · Impressum: example.com/impressum',
    locale: 'de',                        // force a language for every mail
  },
  buildEmailHTML: async ({ url, language }) => '<html>…</html>',   // full control
}
```

Emails are rendered as responsive HTML with inline CSS plus a plain-text
alternative, in German and English (resolved from the branding locale, then the
request language, then English). Per-context overrides work through
`contexts.<name>.email`. Custom `buildEmailHTML` templates are used as-is.

### OAuth (optional)

```ts
enableOAuth: true,
oauth: {
  autoCreateUsers: false,             // default
  allowUser: async ({ user }) => Boolean(user),
  providers: { google: { clientId: '…', clientSecret: '…' } },
}
```

Never trust an unverified provider email: an unverified address is only ever
matched against an already linked social identity, so it cannot be used to take
over an existing account.

---

## API endpoints

| Method   | Path                                      | Auth    | Purpose                                                            |
| -------- | ----------------------------------------- | ------- | ------------------------------------------------------------------ |
| `POST`   | `/api/auth/magic-link/request`            | public  | Send a login link (identical response for every input).            |
| `POST`   | `/api/auth/magic-link/verify`             | public  | Consume the link and start a session.                              |
| `POST`   | `/api/auth/webauthn/register-options`     | session | Registration challenge (HttpOnly challenge cookie).                |
| `POST`   | `/api/auth/webauthn/register-verify`      | session | Verify attestation, store the credential for the **session user**. |
| `POST`   | `/api/auth/webauthn/authenticate-options` | public  | Usernameless login challenge.                                      |
| `POST`   | `/api/auth/webauthn/authenticate-verify`  | public  | Verify assertion, start a session.                                 |
| `GET`    | `/api/auth/webauthn/credentials`          | session | List own credential metadata.                                      |
| `PATCH`  | `/api/auth/webauthn/credentials/:id`      | session | Rename an owned credential.                                        |
| `DELETE` | `/api/auth/webauthn/credentials/:id`      | session | Remove an owned credential.                                        |
| `POST`   | `/api/auth/webauthn/has-credentials`      | session | `{ hasPasskey: boolean }`.                                         |
| `POST`   | `/api/auth/refresh`                       | session | Wrapper around Payload's own refresh operation.                    |
| `POST`   | `/api/auth/logout`                        | session | Ends the current session.                                          |
| `POST`   | `/api/auth/logout-all`                    | session | Ends every session of the user ("sign out everywhere").            |
| `POST`   | `/api/auth/oauth/:provider`               | public  | OAuth initiate (when enabled).                                     |
| `GET`    | `/api/auth/oauth/:provider/callback`      | public  | OAuth callback (when enabled).                                     |
| `POST`   | `/api/auth/onboarding`                    | session | Store first/last name (when onboarding is enabled).                |

Payload's own endpoints keep working unchanged: `/api/users/login`,
`/api/users/me`, `/api/users/refresh-token`, `/api/users/logout`.

---

## Security model

**Sessions are Payload's.** The plugin signs with `payload.secret`
(`sha256(PAYLOAD_SECRET)` truncated to 32 hex chars — Payload's own derivation),
uses the users collection's `auth.tokenExpiration`, appends the session id
(`sid`) to the user's `sessions` array, and sets the `payload-token` cookie with
Payload's cookie helper. As a consequence refresh, logout and access control are
Payload's implementations, not re-implementations.

> v0.2.0 signed its own tokens with the raw `PAYLOAD_SECRET` and installed its
> own auth strategy. Payload could not verify those tokens, so a session died as
> soon as the browser tried to refresh it (~15 minutes). That code is gone.

**The local strategy stays enabled, and that is deliberate.** Payload only
registers its `local-jwt` strategy, injects the `sessions` array field and lets
refresh extend a session while `auth.disableLocalStrategy` is off. The plugin
therefore never overrides `strategies` and never disables the local strategy.
The consequence is that Payload requires a password when a user is created;
passwordless accounts get a random secret via `generateUnusablePassword()`. See
_Migration_ for how to turn the fallback into a documented, deliberate choice.

**Internal collections are closed.** `webauthn-credentials`,
`webauthn-challenges`, `magic-link-tokens` and `auth-rate-limits` deny
`create`/`read`/`update`/`delete` over REST for everyone and are hidden in the
admin panel. Credentials are only written by
`/api/auth/webauthn/register-verify` and always bound to the authenticated
session user; `user`, `credentialID`, `publicKey`, `transports` and the device
metadata are additionally locked on the field level. v0.2.0 allowed any
authenticated user to `POST /api/webauthn-credentials` with a foreign `user` id,
which allowed signing in as that person.

**Single-use everything.** Challenges and magic link tokens are stored
server-side and consumed with a conditional, atomic update (`consumedAt` unset +
`expiresAt` in the future + matching type/owner). Replaying an attestation, an
assertion or a magic link fails. Magic link tokens are stored as SHA-256 hashes
only and use a purpose-bound signing key, so they can never be confused with a
session token.

**No enumeration.** The magic link request endpoint answers identically for
existing, unknown and disallowed addresses, never creates accounts by default
and always uses the generic response even when the mail provider fails. Passkey
login takes no email address at all — the browser offers the discoverable
credentials for the relying party.

**Rate limiting is real.** Database-backed fixed windows, per address and per
IP, for the flows an attacker would otherwise script.

**Trusted origins only.** Magic link URLs, OAuth redirects and the WebAuthn
origin/rpID are built from `serverURL`/`allowedOrigins`; a forged
`Host`/`X-Forwarded-Host` header cannot make the server email a link to an
attacker domain.

### Production checklist

- Serve the admin over HTTPS and set `serverURL` + `rpID` explicitly. In
  production an explicit `serverURL` is **required**: without it the plugin
  throws at startup instead of falling back to `http://localhost:3000`.
- Every origin in `allowedOrigins` must live under `rpID`; the plugin logs an
  error on `onInit` if one does not.
- Configure an access rule (`access.isAllowed`, `access.allowedRoles` or
  `access.allowedDomains`) — without one, **every** login is denied. Use
  `access.allowAllExistingUsers: true` only if the users collection itself is
  your allowlist.
- Set `rateLimit.clientIpHeaders` to the header **your** proxy overwrites
  (`['x-vercel-forwarded-for']` on Vercel — the default there).
- Keep `admin.autoRefresh: true` so long-lived sessions actually refresh.
- Verify your sender domain (SPF/DKIM) and set `EMAIL_FROM_ADDRESS`.
- Keep `enableAgentLogin` off in production.
- Prefer 2FA on the mail account: the mailbox is the recovery path.

---

### Hardening details worth knowing

- **The access rules gate every login, including passwords.** Payload's own
  email+password login and its password-reset flow stay available on the users
  collection — they are the reason sessions can be native at all. A
  `beforeLogin` hook applies `access.isAllowed` / `allowedRoles` /
  `allowedDomains` to those paths too, so an account excluded from magic link
  and passkey login cannot obtain a session by resetting its password.
  Rejections use Payload's own `AuthenticationError`, so they look exactly like
  a wrong password. The hook re-reads the user with `depth: 1`, which is what
  makes relationship roles work for password logins as well.
- **A lost role loses the sessions it granted.** `/api/auth/refresh` re-checks
  the rules on every refresh and revokes the user's sessions when they no longer
  pass, and an `afterChange` hook clears the `sessions` array when roles, email
  or application context change — so Payload's own `/api/users/refresh-token`
  cannot keep a revoked session alive either.
  `access.revokeSessionsOnAccessChange: false` turns the hook off.
- **Password lockout does not lock out passkeys.** Payload's
  `maxLoginAttempts`/`lockTime` lock exists to stop password guessing. Blocking
  passkey, magic link and OAuth logins with it would let an attacker who knows
  an admin's address lock that admin out of every login path with five wrong
  passwords, so those paths ignore the lock by default and a successful
  passwordless login clears it. `accountLockout.blockPasswordlessLogins: true`
  restores the strict behaviour.
- **A magic link is bound to the address it was sent to.** At verification the
  account's _current_ email must equal the email on the token, and
  `magicLink.allowUser` plus the access rules are re-evaluated — a link that was
  mailed before the address changed (or before a role was revoked) is dead.
- **OAuth only creates accounts from verified addresses.** An unverified
  provider email (Facebook never returns `email_verified`) can log in to an
  account that is already linked to that provider identity, but it can never
  create an account — and the access rules run _before_ the account is created,
  so a rejected login leaves nothing behind.
- **Passkey registration is a step-up operation** (see _Passkeys_).
- **One session belongs to one collection.** Payload authenticates every auth
  collection through the same strategy list, so `req.user` may be a document
  from another collection. Every authenticated handler checks
  `req.user.collection` before using `req.user.id`: with
  `customIDType: 'number'` two collections can share an id, and without the
  check a credential could be attached to the wrong account.
- **OAuth is bound to the browser.** The signed `state` (which carries the PKCE
  verifier) is paired with a short-lived HttpOnly nonce cookie, so a callback
  URL cannot be handed to a victim to sign them into somebody else's account.
- **Only trust forwarded headers your edge overwrites.** On Vercel the default
  is `['x-vercel-forwarded-for']` (Vercel overwrites it, so rotating it is
  impossible); everywhere else it is the right-most `x-forwarded-for` entry (the
  one the closest proxy appended), not the client-claimed first one. If nothing
  in front of your app overwrites those headers, set `clientIpHeaders: []` —
  every client then shares one bucket, which is safer than an unlimited
  per-request budget. If the counter store fails, the limiter degrades to a
  per-instance in-memory window instead of allowing everything.
- **Timing is padded, not eliminated.** `magicLink.minResponseMs` (default 1200
  ms) answers both the sent and the rejected paths no earlier than the floor.
  That removes the difference while your mail provider is faster than the floor;
  a slow provider still leaks timing. Send mail through a queue if address
  enumeration is part of your threat model.
- **Atomicity is verified on MongoDB.** Single-use consumption relies on
  `payload.db.updateOne({ where })` matching atomically, which is implemented
  and tested on `@payloadcms/db-mongodb`. Re-verify before using another
  database adapter.
- **Log hygiene.** Log lines refer to addresses by a truncated hash, not the raw
  value. `lastLoginIp` intentionally records the resolved client IP, so treat it
  as a hint rather than as proof.

## Migration from 0.2.0

v0.3.0 is a **breaking release**. Behaviour and option changes:

| Removed / changed in 0.2.0                                                                                           | 0.3.0                                                                                                                                                                                             |
| -------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Custom `sessions` collection + `refresh-token` cookie + `/api/auth/refresh` implementation                           | Removed. Sessions are Payload sessions (`payload-token`, `sessions` array). `/api/auth/refresh` is a thin wrapper over `payload.refreshOperation`.                                                |
| `sessionsCollectionSlug`, `sessionCleanup`, `contexts.*.sessionLifetime`, `tokens.defaultSessionLifetime`            | Removed. Use `tokens.accessTokenLifetime` (Payload's `tokenExpiration`) instead.                                                                                                                  |
| `magicLink.autoCreateUsers` default `true`                                                                           | Default **`false`**.                                                                                                                                                                              |
| `enableOAuth` default `true`                                                                                         | Default **`false`**.                                                                                                                                                                              |
| `webauthn.canManageUser` only                                                                                        | Also `maxPerUser`, `promptAfterLogin`, `promptReminderDays`, `userVerification`.                                                                                                                  |
| In-memory rate limiting                                                                                              | Database-backed limiter (new `auth-rate-limits` collection).                                                                                                                                      |
| Challenge inside a signed JWT (`challengeToken` in responses)                                                        | Server-side challenge + HttpOnly challenge cookie. Responses no longer contain `challengeToken`; the shipped components handle this automatically.                                                |
| `signAccessToken`/`verifyAccessToken`/`signChallengeToken`/`generateDeviceFingerprint` exports                       | Removed (Payload owns session tokens now).                                                                                                                                                        |
| `AUTH_STRATEGY_NAME` export                                                                                          | Removed (no custom strategy).                                                                                                                                                                     |
| No access rule configured → every existing user could log in                                                         | **Every login is denied** until `access.isAllowed`/`allowedRoles`/`allowedDomains` is configured, or `access.allowAllExistingUsers: true` is set deliberately. A startup error names the options. |
| `serverURL` fell back to `http://localhost:3000`                                                                     | **Throws in production** (`NODE_ENV=production`) when neither `serverURL` nor `NEXT_PUBLIC_SERVER_URL` is set.                                                                                    |
| `rpID` was effectively ignored (derived from the request host)                                                       | The configured `rpID` **wins**, accepts apex + subdomains, and origins that do not live under it are reported on `onInit`.                                                                        |
| `magicLink.minResponseMs` default `400`                                                                              | Default **`1200`** (above typical mail latency).                                                                                                                                                  |
| `rateLimit.clientIpHeaders` default `['x-vercel-forwarded-for', 'cf-connecting-ip', 'x-real-ip', 'x-forwarded-for']` | Default is now environment-aware: `['x-vercel-forwarded-for']` on Vercel, otherwise `['x-forwarded-for']` (right-most entry). Configure it explicitly for other topologies.                       |
| Per-address magic link limit answered `429`                                                                          | Counts only requests that would send, and answers the generic `200` instead — no existence oracle. The last delivered link stays valid.                                                           |
| Passkey registration accepted any valid session                                                                      | Requires a session younger than `webauthn.registrationMaxSessionAgeSeconds` (default 10 min); otherwise `401 { code: 'reauth_required' }`.                                                        |
| Payload's password lock blocked every login path                                                                     | Passkey/magic link/OAuth logins ignore the lock and clear it; `accountLockout.blockPasswordlessLogins: true` restores the old behaviour.                                                          |

Also:

- Add a MongoDB TTL-capable setup (MongoDB Atlas/Self-hosted) — the plugin
  creates TTL indexes on `expiresAt` in its three short-lived collections on
  `onInit`. Payload's field config cannot express `expireAfterSeconds`, so the
  indexes are created directly on the mongoose adapter and queries filter on
  `expiresAt` as well, meaning a delayed sweep can never resurrect an expired
  record.
- The plugin now injects German **and** English into `config.i18n`. The app's
  own `supportedLanguages` entries win, so removing German is a one-line
  override.
- Left-over documents in a v0.2.0 `sessions` collection can be dropped; nothing
  reads them any more. Note that all existing users are signed out once (tokens
  change shape).
- **Carry your old WebAuthn rpID over 1:1.** Passkeys are scoped to the rpID
  they were registered for. If your previous setup used an apex domain
  (`WEBAUTHN_RP_ID=example.com`) while users reach the app on `www.example.com`,
  set `rpID: 'example.com'` and list both origins in `allowedOrigins`. Because a
  configured `rpID` now wins over the request host, the existing credentials
  keep working. Changing the rpID after cutover would invalidate every passkey.
- **Set an access rule before you upgrade.** Without one, the plugin denies all
  logins (that is the point). For a Sparrer-style setup that means
  `access: { allowedRoles: ['admin', 'editor'], roleFields: ['roles'] }`.
- **Roles are now read with `depth: 1`** (and can be customized with
  `access.resolveRoles`), so relationship roles work — including for Payload's
  own password login. Nothing to change if you use a plain `select` role.
- **Passwordless logins no longer respect the password lockout.** A passkey,
  magic link or OAuth login succeeds on a locked account and clears the lock.
  Set `accountLockout.blockPasswordlessLogins: true` if you relied on the lock
  covering every path.
- **Passkey registration needs a fresh session.** A user who logged in more than
  10 minutes ago has to authenticate again before adding a passkey; the shipped
  admin components perform the magic link / passkey step-up automatically.
- **Rolling out:** the access rules now also revoke sessions when a user's
  roles, email or application context change. Expect affected users to be signed
  out once when you edit their roles
  (`access.revokeSessionsOnAccessChange: false` opts out).

---

## Admin UI components

The plugin injects its components automatically (`adminUI.enabled: true`):

- `AdminMagicLinkLogin` — `admin.components.beforeLogin`: magic link form,
  passkey button and conditional-UI autofill on the email field.
- `AdminLoginButtons` — `admin.components.afterLogin`: passkey and OAuth
  buttons.
- `AddPasskeyPrompt` — `admin.components.beforeDashboard`: the dismissible "add
  a passkey for this device?" prompt (remembered per device, only shown while
  the account has no passkey at all).
- `PasskeyManagementField` — a UI field on the users collection to list, add,
  rename and remove your own passkeys.

Every component is also exported from `@trieb.work/payload-auth-pwless/client`
for custom layouts, together with the browser helpers
(`authenticateWithPasskey`, `registerPasskey`, …) and `usePluginT()` for
translations.

### Translations

Strings live in the `payloadAuthPlugin` namespace and follow the admin panel's
language switcher. Override them from your app:

```ts
i18n: {
  translations: {
    de: { payloadAuthPlugin: { magicLink: { submit: 'Link anfordern' } } },
  },
}
```

---

## Development

```bash
pnpm install --ignore-scripts   # installs dependencies without running scripts
pnpm dev                        # dev Payload + Next app on http://localhost:3000 (in-memory MongoDB)
pnpm typecheck && pnpm lint && pnpm format:check
pnpm test:int                   # vitest: unit tests + integration tests (real Payload + in-memory MongoDB)
pnpm exec playwright install chromium
pnpm test:e2e                   # Playwright: real browser, real Next server
pnpm build                      # dist/ (types + swc)
```

The `dev/` app runs a zero-config in-memory MongoDB replica set; set
`DATABASE_URL`/`MONGODB_URI` to use a real database. `pnpm dev:generate-types`
and `pnpm dev:generate-importmap` regenerate `dev/payload-types.ts` and the
admin import map after schema or component changes.

---

## Reporting security issues

Please do not open a public issue for a vulnerability. Email
[security@trieb.work](mailto:security@trieb.work) with a description and, if
possible, a reproduction. This repository was affected by an upstream account
compromise in August 2026 (obfuscated payload in `eslint.config.js`, removed in
`5abd4ca`); the history is public and `pnpm install --ignore-scripts` plus a
dependency audit is still the recommended first step for any downstream user.

## License

MIT
