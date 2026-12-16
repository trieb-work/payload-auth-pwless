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

**Requires Payload 3.60.0 or newer** (`payload`, `@payloadcms/ui`,
`@payloadcms/next` and `@payloadcms/translations`, all on the same version).
Native sessions need the session helpers from `payload/shared`, and the admin
notices that replace the forgot-password and create-first-user views need
`admin.components.views.<key>` overrides of built-in views, which
`@payloadcms/next` only honours from 3.60.0. On an older Payload the plugin is
not supported, and the package manager warns about the peer range.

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
  **MongoDB-only:** the TTL cleanup and the atomic counting rely on MongoDB. On
  Postgres, SQLite or any other adapter, run
  [`cleanupExpiredAuthRecords`](#non-mongodb-databases) from a job/cron — see
  _Non-MongoDB databases_.
- **Payload-native sessions** — same secret, `tokenExpiration`, `sessions`
  array, `payload-token` cookie attributes, `/api/users/refresh-token`, logout
  and "sign out everywhere". The access rules are enforced on Payload's own
  refresh endpoint too.
- **No password endpoints unless you ask for them** — Payload's email+password
  login, password reset and first-user registration answer `403` by default
  (`passwordLogin.enabled`).
- **Branded transactional emails** — responsive HTML with inline CSS, plain-text
  alternative, German + English, logo/primary colour/product name/footer
  configurable, sent through `payload.sendEmail` (works with any email adapter).
  Reword any text or add another language with `email.messages` /
  `email.translate` (see _Emails_).
- **German and English admin UI** through Payload's own i18n mechanism. The
  plugin only joins the languages your app already configured (it never adds
  `de`/`en` to an app that did not ask for them), and every string stays
  overridable per app.
- **Optional OAuth** (Google, Facebook, Microsoft Entra ID) with PKCE, a
  browser-bound `state` cookie and no automatic account creation.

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

Vercel is one example of a deployment topology, not a requirement — the plugin
itself is host-agnostic and never inspects the hosting environment. Everything
Vercel-specific below is labelled, and it is plain configuration you opt into.

```ts
// payload.config.ts
authPlugin({
  // REQUIRED in production — the plugin throws without it.
  serverURL: 'https://www.example.com',
  // Keep the WebAuthn rpID stable and let it cover apex + www. The configured
  // value wins over the request host; every origin below must live under it.
  allowedOrigins: ['https://example.com', 'https://www.example.com'],
  rpID: 'example.com',
  rpName: 'Example Inc.',
  access: {
    // Only these roles may log in. `roles` is a relationship -> depth: 1
    // populated docs.
    allowedRoles: ['admin', 'editor'],
    roleFields: ['roles'],
  },
  // Example: Vercel — Vercel overwrites this header at its edge, so a client
  // cannot rotate it. On any other host, name the header *your* edge
  // overwrites (see "Client IP headers" below).
  rateLimit: { clientIpHeaders: ['x-vercel-forwarded-for'] },
  enableOAuth: false,
  enableAgentLogin: false,
  magicLink: { autoCreateUsers: false },
})
```

Environment on Vercel: `PAYLOAD_SECRET`, `NEXT_PUBLIC_SERVER_URL` (same value as
`serverURL`), `EMAIL_FROM_ADDRESS` plus the credentials of your email adapter.

Then, for an allowed user:

1. Create the user in the admin panel (Payload requires a password here because
   its local strategy stays enabled — see _Security model_ below). Use
   `generateUnusablePassword()` if you want a passwordless account.
2. The user opens `/admin/login`, enters their email and receives a login link.
3. After the first login the plugin offers to store a passkey for that device.
4. From then on: one tap, Face ID / Touch ID / Windows Hello.

---

## Options

The complete option reference. Defaults are the ones the plugin applies when you
omit the option.

### Option reference

#### Core

| Option                          | Default                  | Description                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `serverURL`                     | `NEXT_PUBLIC_SERVER_URL` | Application URL. Used for links, OAuth callbacks and as the fallback WebAuthn origin. **Required in production**: without it (option or env var) the plugin throws at startup instead of falling back to `http://localhost:3000`.                                                                                                                                                           |
| `usersCollectionSlug`           | `'users'`                | The existing users collection the plugin extends.                                                                                                                                                                                                                                                                                                                                           |
| `webauthnCollectionSlug`        | `'webauthn-credentials'` | Passkey credentials collection the plugin creates (internal, hidden, API access denied).                                                                                                                                                                                                                                                                                                    |
| `challengesCollectionSlug`      | `'webauthn-challenges'`  | Short-lived WebAuthn challenge collection (internal, hidden). Gets a MongoDB TTL index on `expiresAt`; other adapters need [`cleanupExpiredAuthRecords`](#non-mongodb-databases).                                                                                                                                                                                                           |
| `magicLinkTokensCollectionSlug` | `'magic-link-tokens'`    | Hashed, single-use magic link token collection (internal, hidden). MongoDB TTL index on `expiresAt`; other adapters need `cleanupExpiredAuthRecords`.                                                                                                                                                                                                                                       |
| `rateLimitCollectionSlug`       | `'auth-rate-limits'`     | Rate limit counter collection (internal, hidden). MongoDB TTL index on `expiresAt`; other adapters need `cleanupExpiredAuthRecords`.                                                                                                                                                                                                                                                        |
| `allowedOrigins`                | `[serverURL]`            | Origins allowed for WebAuthn ceremonies and for link building. A request host that is not listed falls back to `serverURL` — a forged `Host` header cannot redirect a login link. Every entry must live under `rpID` (checked on `onInit`).                                                                                                                                                 |
| `rpID`                          | hostname of `serverURL`  | WebAuthn relying-party ID. **A configured `rpID` wins over the request host**: ceremonies are only served for an origin whose host is the rpID or a subdomain of it (so `rpID: 'example.com'` accepts `example.com` _and_ `www.example.com`). Without it the rpID is derived from the allowlisted request origin (warned about in production). **Never change it after credentials exist.** |
| `rpName`                        | `'Payload'`              | Name shown by the authenticator during registration. Doubles as the default email product name.                                                                                                                                                                                                                                                                                             |
| `cookies.secure`                | derived from `serverURL` | Force the `Secure` attribute on the auth cookie. Derived from the URL scheme, **not** from `NODE_ENV` — `next start` forces `NODE_ENV=production` even on plain-http localhost.                                                                                                                                                                                                             |
| `tokens.accessTokenLifetime`    | `7200` (2 h)             | Payload's `auth.tokenExpiration`: the JWT lifetime and the session entry lifetime. Raise it (e.g. `90 * 24 * 60 * 60`) together with `admin.autoRefresh: true` for long-lived sessions.                                                                                                                                                                                                     |
| `tokens.magicLinkValidity`      | `900` (15 min)           | Magic link validity, and the window `magicLink.minResponseMs` pads.                                                                                                                                                                                                                                                                                                                         |
| `enableMagicLink`               | `true`                   | Register the magic link endpoints and the admin login form.                                                                                                                                                                                                                                                                                                                                 |
| `enableWebAuthn`                | `true`                   | Register the passkey endpoints and passkey UI.                                                                                                                                                                                                                                                                                                                                              |
| `enableOAuth`                   | **`false`**              | Register the OAuth endpoints.                                                                                                                                                                                                                                                                                                                                                               |
| `enableOnboarding`              | `true`                   | Register `firstName`/`lastName`/`onboardingComplete` fields and `/api/auth/onboarding`.                                                                                                                                                                                                                                                                                                     |
| `enableAgentLogin`              | `false`                  | **Dev/CI only.** Registers `/api/auth/agent-login` (localhost hostnames + shared secret). Never enable in production.                                                                                                                                                                                                                                                                       |
| `contexts`                      | `{}`                     | Optional application contexts: `contexts.<name>.loginPath` and `contexts.<name>.email` (all email options, incl. `messages`/`translate`).                                                                                                                                                                                                                                                   |
| `defaultContext`                | first context key        | Context assigned to auto-created users and to the admin login components when `adminUI.context` is unset.                                                                                                                                                                                                                                                                                   |

#### Access control

Every rule below is enforced on **every** session-issuing path — magic link
request _and_ verify, passkey login, passkey registration, OAuth, Payload's own
email+password login, password reset and token refresh. See _Access control_.

| Option                                   | Default          | Description                                                                                                                                                                                        |
| ---------------------------------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `access.isAllowed`                       | –                | Async rule (`({ user, req, method, payload, email, context }) => boolean`) that can be the only configured rule. A thrown rejection counts as a denial and is logged.                              |
| `access.allowedRoles`                    | `[]`             | Roles that may log in, read through `roleFields`. Empty = no role restriction.                                                                                                                     |
| `access.roleFields`                      | `['role']`       | Field(s) on the users collection holding the role(s): plain strings, `hasMany` selects, relationship ids and populated relationship documents.                                                     |
| `access.roleDocumentKeys`                | `['slug', 'id']` | Keys read from a **populated** relationship document to derive the role name. The document id is always matchable on top of these keys, so `allowedRoles` may list a role name, an id, or both.    |
| `access.resolveRoles`                    | built-in         | Fully custom resolver `({ user, payload, req, method, email }) => string[]` for relationships that are not populated (e.g. loaded with `depth: 0`). A resolver that throws yields no roles (deny). |
| `access.allowedDomains`                  | `[]`             | Email domains allowed to log in. Empty = every domain.                                                                                                                                             |
| `access.allowAllExistingUsers`           | **`false`**      | Explicit opt-in for "every existing user of the users collection may log in". Without it, and without any other rule, **every login is denied**.                                                   |
| `access.revokeSessionsOnAccessChange`    | `true`           | Clear a user's `sessions` when their roles, email or application context change, so a revoked role also revokes the sessions it granted.                                                           |
| `access.revokeSessionsOnFields`          | `[]`             | Further user fields (e.g. a `status` flag your `isAllowed` rule reads) whose change also clears the user's `sessions`.                                                                             |
| `accountLockout.blockPasswordlessLogins` | **`false`**      | Let Payload's password-failure lock (`maxLoginAttempts`/`lockTime`) block passkey/magic link/OAuth logins too. Off: an attacker cannot lock an account out of every login path.                    |

#### Magic link

| Option                      | Default     | Description                                                                                                                                               |
| --------------------------- | ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `magicLink.autoCreateUsers` | **`false`** | Create an account when no user exists for the address (passwordless self-registration). See the warning below — this is the single most dangerous option. |
| `magicLink.allowUser`       | –           | Extra guard `({ user, email, context, payload, req }) => boolean` that has to pass in addition to the access rules.                                       |
| `magicLink.getLoginPath`    | `'/login'`  | Resolves the login path the magic link points at; takes precedence over `contexts.<name>.loginPath`. Useful for host-based routing.                       |
| `magicLink.minResponseMs`   | `1200`      | Response floor for the request endpoint, so the sent and the rejected path take (nearly) the same time. Set `0` to disable.                               |

#### Passkeys (WebAuthn)

| Option                                      | Default      | Description                                                                                                                                                                           |
| ------------------------------------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `webauthn.canManageUser`                    | –            | `(reqUser, targetUserId) => boolean \| Promise<boolean>` for support tooling that manages someone else's passkeys. Only an exact `true` grants access. Users always manage their own. |
| `webauthn.maxPerUser`                       | `20`         | Upper bound of passkeys per user.                                                                                                                                                     |
| `webauthn.promptAfterLogin`                 | `true`       | Offer to store a passkey for this device right after a successful login.                                                                                                              |
| `webauthn.promptReminderDays`               | `30`         | How long a dismissal of that prompt is honoured per device.                                                                                                                           |
| `webauthn.registrationMaxSessionAgeSeconds` | `600`        | A passkey outlives the session, so registering one requires a session younger than this (step-up). `0` disables the check; the API answers `401 { code: 'reauth_required' }`.         |
| `webauthn.userVerification`                 | `'required'` | `'required'` forces a biometric/PIN check for every ceremony; `'preferred'` accepts a device without one.                                                                             |

#### Rate limiting

| Option                               | Default                            | Description                                                                                                                                                                                                                                                                           |
| ------------------------------------ | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rateLimit.enabled`                  | `true`                             | Turn rate limiting off (not recommended in production).                                                                                                                                                                                                                               |
| `rateLimit.clientIpHeaders`          | `['x-forwarded-for']`              | Headers the client IP is read from, in order of trust (right-most `x-forwarded-for` entry). Never guessed from the environment: name the header your edge overwrites (e.g. `['x-vercel-forwarded-for']`, `['cf-connecting-ip']`). `[]` trusts no header — everyone shares one bucket. |
| `rateLimit.forwardedForIndex`        | `'last'`                           | Which entry of a comma-separated `x-forwarded-for` is used: the one the closest proxy appended (`'last'`, safe) or the client-claimed first one (`'first'`).                                                                                                                          |
| `rateLimit.magicLinkRequestPerEmail` | `{ max: 3, windowSeconds: 900 }`   | Magic link requests per email address. Counted only for requests that would send a link, and never answered with `429`. Links already sent keep their original expiry — the limit never extends or revives one.                                                                       |
| `rateLimit.magicLinkRequestPerIp`    | `{ max: 10, windowSeconds: 900 }`  | Magic link requests per client IP. The hard backstop of the two address limits; the only magic link rule that answers `429`.                                                                                                                                                          |
| `rateLimit.magicLinkVerifyPerIp`     | `{ max: 30, windowSeconds: 900 }`  | Magic link verification attempts per client IP.                                                                                                                                                                                                                                       |
| `rateLimit.passwordResetPerEmail`    | `{ max: 3, windowSeconds: 900 }`   | Payload's `forgot-password` requests per address — only with `passwordLogin.enabled`. Every request counts, existing address or not; over the limit is rejected before any mail is sent.                                                                                              |
| `rateLimit.passwordResetPerIp`       | `{ max: 10, windowSeconds: 900 }`  | Payload's `forgot-password` requests per client IP — only with `passwordLogin.enabled`.                                                                                                                                                                                               |
| `rateLimit.passkeyOptionsPerIp`      | `{ max: 60, windowSeconds: 60 }`   | Passkey challenge creations per client IP — the only unauthenticated challenge endpoint.                                                                                                                                                                                              |
| `rateLimit.passkeyAuthenticatePerIp` | `{ max: 30, windowSeconds: 60 }`   | Passkey login verifications per client IP.                                                                                                                                                                                                                                            |
| `rateLimit.passkeyRegisterPerUser`   | `{ max: 10, windowSeconds: 3600 }` | Passkey registrations per user.                                                                                                                                                                                                                                                       |

#### Emails

Every option below also exists per context (`contexts.<name>.email.<option>`),
where it wins over the global value.

| Option                        | Default              | Description                                                                                                                                                                                                                                                             |
| ----------------------------- | -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `email.from`                  | `EMAIL_FROM_ADDRESS` | The `from` address, e.g. `'Login <login@example.com>'`.                                                                                                                                                                                                                 |
| `email.subject`               | localized default    | Magic link subject. A static string is the base text that `email.messages.<lang>.subject` and `email.translate` can still replace per language. A function (`({ context }) => string`) is also accepted and always wins.                                                |
| `email.notifyOnPasskeyAdded`  | `true`               | Send the "new passkey added" security notification to the account owner.                                                                                                                                                                                                |
| `email.messages`              | –                    | Per-language text overrides, `{ de: { subject: '…' }, fr: { note: '…' } }`. Keys are BCP-47 tags and may name a language the plugin does not ship — that is how an app adds one. Anything not overridden keeps the built-in text (German for `de*`, English otherwise). |
| `email.translate`             | –                    | `({ template, key, language, defaultText, variables }) => string \| undefined`, called for every text after `email.messages`. Return a string to replace it, `undefined` to keep it.                                                                                    |
| `email.branding.productName`  | `rpName`             | Product name in the header and copy.                                                                                                                                                                                                                                    |
| `email.branding.primaryColor` | `'#2563eb'`          | Accent colour of the button and links.                                                                                                                                                                                                                                  |
| `email.branding.logoUrl`      | –                    | Absolute URL of a logo image shown in the header.                                                                                                                                                                                                                       |
| `email.branding.footerText`   | product name         | Legal/help text in the footer.                                                                                                                                                                                                                                          |
| `email.branding.locale`       | request language     | Force a language for every mail, any BCP-47 tag.                                                                                                                                                                                                                        |
| `email.buildEmailHTML`        | built-in template    | `({ url, language, email, context }) => string` for a fully custom HTML body.                                                                                                                                                                                           |

#### Password login

Payload's own email+password endpoints. They are **off by default**, which is
what a passwordless-only v0.2.0 install did through
`disableLocalStrategy: true`. While they are off, the admin login view hides the
password form and the forgot-password and create-first-user views show a notice
instead (see _Password login_ under Migration).

| Option                  | Default     | Description                                                                                                                                                                                                                                                                                             |
| ----------------------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `passwordLogin.enabled` | **`false`** | `false`: `/api/<users>/login`, `/forgot-password`, `/reset-password` and `/first-register` answer `403` (and `forgot-password` sends no mail). `true`: they work, every login still passes the access rules, and `forgot-password` is rate limited per address and per IP (`rateLimit.passwordReset*`). |

#### OAuth

| Option                               | Default                                                                                     | Description                                                                                                                                                                                                                                |
| ------------------------------------ | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `oauth.providers.google`             | `GOOGLE_OAUTH_CLIENT_ID` / `GOOGLE_OAUTH_CLIENT_SECRET`                                     | `{ clientId, clientSecret }`.                                                                                                                                                                                                              |
| `oauth.providers.facebook`           | `FACEBOOK_OAUTH_CLIENT_ID` / `FACEBOOK_OAUTH_CLIENT_SECRET`                                 | `{ clientId, clientSecret }`.                                                                                                                                                                                                              |
| `oauth.providers.microsoft`          | `MICROSOFT_OAUTH_CLIENT_ID` / `MICROSOFT_OAUTH_CLIENT_SECRET` / `MICROSOFT_OAUTH_TENANT_ID` | `{ clientId, clientSecret, tenantId, allowGuests? }`. `tenantId` is a tenant ID (GUID, recommended) or a verified tenant domain; `common`, `organizations` and `consumers` are rejected at startup. See _Microsoft Entra ID_ below.        |
| `oauth.allowUser`                    | –                                                                                           | Extra guard, same shape as `magicLink.allowUser`.                                                                                                                                                                                          |
| `oauth.autoCreateUsers`              | **`false`**                                                                                 | Create an account for a provider email that has none. Only ever honoured for a **verified** provider email.                                                                                                                                |
| `oauth.linkByEmail`                  | **`false`**                                                                                 | Attach a provider identity to an **existing** account with the same verified email. Off: only identities that are already linked can sign in. When on, the link is written only after the access rules and `allowUser` accepted the login. |
| `oauth.providers.<name>.linkByEmail` | `oauth.linkByEmail` (Microsoft: **`false`**, the global flag does not apply)                | Per-provider override of `oauth.linkByEmail` (any provider). Lets you trust e-mail addresses from one provider only. Microsoft needs an explicit `true` and a `xms_edov` token.                                                            |
| `oauth.applicationContext`           | `defaultContext`                                                                            | Application context assigned to users created through OAuth.                                                                                                                                                                               |

#### Onboarding

| Option            | Default | Description                                                                                                                                                                                                                                |
| ----------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `onboarding.path` | –       | Path of the frontend onboarding UI (string, or `({ context, host }) => string`). When set, users with incomplete profiles are redirected to `<path>?step=onboarding`. Otherwise `returnUrl` is honoured (falling back to the admin route). |

#### Admin UI

| Option                           | Default              | Description                                                                                                                |
| -------------------------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `adminUI.enabled`                | `true`               | Inject the login components, the passkey management field and the post-login passkey prompt. Set `false` to wire your own. |
| `adminUI.context`                | `defaultContext`     | Application context used by the admin login components (magic link + OAuth).                                               |
| `adminUI.redirectPath`           | Payload admin route  | Where the admin login components redirect after a successful login.                                                        |
| `adminUI.oauthProviders`         | configured providers | OAuth providers to show login buttons for.                                                                                 |
| `adminUI.passkeyManagementField` | `enableWebAuthn`     | Inject the passkey management UI field into the users collection.                                                          |

The injected components call `<serverURL><routes.api>/auth/...` — they follow
your Payload `serverURL` and `routes.api` instead of assuming `/api`. The
standalone `LoginForm` runs in your own frontend, so give it the same base
through its `apiBase` prop.

The `afterLogin` group shows a button per configured OAuth provider, plus "Sign
in with Passkey" only when magic links are off (the magic link form already
offers the passkey button and autofill). With the defaults (magic links and
WebAuthn on) and no OAuth providers, the group is not injected at all. In the
passkey management field, a viewer who may not list a user's passkeys (HTTP
`403`) sees a neutral hint instead of an error.

#### Agent login (development only)

| Option                        | Default                             | Description                                                                                                        |
| ----------------------------- | ----------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `agentLogin.allowedHostnames` | `['localhost', '127.0.0.1', '::1']` | Hostnames the dev-only endpoint answers to.                                                                        |
| `agentLogin.email`            | `'agent@localhost.dev'`             | Email of the auto-created agent user.                                                                              |
| `agentLogin.secret`           | `AGENT_AUTO_LOGIN_SECRET`           | Shared secret required as `?secret=`.                                                                              |
| `agentLogin.userData`         | –                                   | Extra field values for the auto-created agent user, e.g. the role your access rule requires (`{ role: 'admin' }`). |

#### Exported helpers

| Export                                                                               | Purpose                                                                                                                   |
| ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| `cleanupExpiredAuthRecords(payload, options?)`                                       | Deletes expired challenges, magic link tokens and rate limit counters through the Local API. See _Non-MongoDB databases_. |
| `issuePayloadSession` / `revokePayloadSession` / `revokeAllPayloadSessions`          | Issue and revoke Payload-native sessions from your own code.                                                              |
| `evaluateAccess`, `hasAccessRule`, `resolveUserRoles`, `extractUserRoles`            | Re-use the plugin's access decisions (e.g. in your own endpoints).                                                        |
| `buildMagicLinkEmail`, `buildPasskeyAddedEmail`, `magicLinkCopy`, `passkeyAddedCopy` | Render the plugin's emails or reuse its built-in copy.                                                                    |
| `resolveRequestLanguage`                                                             | Resolve the email language (BCP-47 tag) for a request.                                                                    |
| `generateUnusablePassword`                                                           | Random password for an account that should stay passwordless.                                                             |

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
  roleFields: ['role'],                  // or ['role', 'roles']
  roleDocumentKeys: ['slug', 'id'],      // keys read from a populated role doc
  resolveRoles: undefined,               // built-in resolver is usually enough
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

#### Relationship roles (`users.roles` → `roles`)

Roles are often a relationship instead of a select. The built-in resolver
understands bare relationship ids and populated documents — by default it
matches a document's `slug` and its id, and `access.roleDocumentKeys` tells it
which other keys hold the role name: the relationship below matches `'admin'`
through `roles.slug` (or through the role document id):

```ts
// users.roles: relationship hasMany, relationTo: 'roles'
// roles: { name: 'Administrator', slug: 'admin' }
access: {
  allowedRoles: ['admin'], // matches roles.slug (or the role document id)
  roleFields: ['roles'],
  roleDocumentKeys: ['slug', 'id'], // default; add 'name' if your roles
  // collection stores the role name there instead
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
  passwordResetPerEmail:    { max: 3, windowSeconds: 900 },   // only with passwordLogin.enabled
  passwordResetPerIp:       { max: 10, windowSeconds: 900 },  // only with passwordLogin.enabled
}
```

Counters live in a collection and are incremented with a single atomic
`findOneAndUpdate`, so the limit is identical on every serverless instance.
Identifiers are keyed-hashed (HMAC with a key derived from `payload.secret`)
before they are stored.

> **MongoDB-only.** The atomic counting above and the TTL sweep of expired
> counters/challenges/tokens depend on MongoDB (`findOneAndUpdate`, TTL
> indexes). On Postgres, SQLite or any other adapter, run
> [`cleanupExpiredAuthRecords`](#non-mongodb-databases) from a job/cron — the
> limits themselves are enforced on every adapter, but nothing expires the rows
> for you.

**Client IP headers are a per-topology decision.** The default is the right-most
`x-forwarded-for` entry — the address the closest proxy appended. The plugin
never inspects its environment to guess your platform, so the default is the
same everywhere and is only right behind a proxy that appends to (or overwrites)
that header. Set `rateLimit.clientIpHeaders` to the header _your_ edge controls.
While you have not set it, the plugin logs one startup warning naming the
implicit default; setting it (even to the same value) acknowledges the choice
and silences the warning.

```ts
// Example: Vercel — the edge replaces this header on every request
rateLimit: { clientIpHeaders: ['x-vercel-forwarded-for'] },

// Example: Cloudflare in front of the app
rateLimit: { clientIpHeaders: ['cf-connecting-ip'] },

// No sanitising proxy at all: trust nothing
rateLimit: { clientIpHeaders: [] },
```

**Requests without a trusted IP share one bucket.** With `clientIpHeaders: []`,
or when the configured header is missing or not an IP address, every such
request is counted in a single constant bucket — never in one derived from the
`User-Agent` or any other client-chosen value, which would hand a script a fresh
bucket per request. That is strict for honest clients behind the same missing
header, which is the right way to fail: fix it by configuring the header.

**Per-address limits only count requests that would send a link.** An attacker
cannot exhaust the budget of an unknown or disallowed address, and hitting the
budget never answers `429` — that would tell the attacker whether an address
exists. Instead the reply stays generic and no new mail goes out. Links that
were already delivered stay valid **until their own original expiry**: the limit
never extends a link and never revives an expired one, so a leaked link is good
for at most `tokens.magicLinkValidity`. The trade-off is deliberate: an attacker
who burns the budget of an address can delay a _new_ link for that address until
the window (15 minutes by default) ends, but cannot lock out a link the owner
already holds. The per-IP rule stays the hard backstop and is the only magic
link limit that answers `429`.

### Non-MongoDB databases

The security guarantees of this plugin are **verified on MongoDB only**
(`@payloadcms/db-mongodb`). On any other adapter the plugin logs a startup
warning, because two properties become weaker:

| Concern                          | On MongoDB                                                             | On Postgres / SQLite / …                                                                                                                                                                               |
| -------------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Expiry of short-lived records    | TTL index on `expiresAt`, created on `onInit` — the database sweeps it | Nothing sweeps the tables: call `cleanupExpiredAuthRecords`                                                                                                                                            |
| Single-use consumption, counters | Atomic conditional update / `findOneAndUpdate`, covered by the tests   | **Read-then-write**: two simultaneous requests can both consume the same magic link or challenge, and a rate limit can be exceeded by the number of in-flight requests. Not covered by the test suite. |

If you run another adapter, treat single-use links and rate limits as
best-effort, keep link validity short, and re-test your adapter before relying
on them.

Expired records are never _valid_: every query in the plugin filters on
`expiresAt` (and on `consumedAt` for single-use checks), so a missing sweep can
only cost storage, never a replayed magic link. Run the cleanup on a schedule:

```ts
// payload.config.ts — a Payload job, or a cron/scheduled route
import { cleanupExpiredAuthRecords } from '@trieb.work/payload-auth-pwless'

export default buildConfig({
  jobs: {
    tasks: [
      {
        slug: 'sweep-auth-records',
        handler: async ({ req }) => {
          const removed = await cleanupExpiredAuthRecords(req.payload)
          return { output: removed }
        },
        schedule: [{ cron: '0 * * * *', queue: 'auth-cleanup' }],
      },
    ],
  },
})
```

Or from anywhere else with a `payload` instance (a cron route, a systemd timer,
a worker):

```ts
const removed = await cleanupExpiredAuthRecords(payload, { limit: 500 })
// { webauthnChallenges: 12, magicLinkTokens: 3, rateLimits: 480 }
```

It deletes through the Local API, so it needs no raw driver access and works
unchanged on every adapter. It looks up at most `limit` (default `500`) expired
ids per collection and deletes exactly those, so a run is bounded even on a
long-neglected database — call it again (or raise `limit`) to drain a bigger
backlog. The collection slugs default to the ones your plugin options resolved
(published on `payload.config.custom`), so a renamed collection needs no extra
argument; collections your config does not register (a disabled feature) are
skipped.

### Emails

```ts
email: {
  from: 'Login <login@example.com>',
  subject: 'Your login link',            // optional, overrides the localized default
  notifyOnPasskeyAdded: true,            // "new passkey added" security notification
  branding: {
    productName: 'Example Inc.',
    primaryColor: '#0f62fe',            // hex colors only; anything else falls back
    logoUrl: 'https://cdn.example.com/logo.png',
    footerText: 'Example Inc. · example.com/legal',
    locale: 'de',                        // force a language for every mail
  },
  buildEmailHTML: async ({ url, language }) => '<html>…</html>',   // full control
}
```

Emails are rendered as responsive HTML with inline CSS plus a plain-text
alternative. The built-in copy is German (for `de*`) and English, resolved from
the branding locale, then the request language. Per-context overrides work
through `contexts.<name>.email`, and custom `buildEmailHTML` templates are used
as-is.

#### Rewording and adding languages

The built-in copy is generic on purpose — it names the action, not your product
or industry. Change single texts, or add a language the plugin does not ship,
without forking a template:

```ts
email: {
  // Per-language overrides. Keys are BCP-47 tags; `fr` is a language the plugin
  // does not ship, and everything you leave out falls back to the built-in
  // English text instead of a raw translation key.
  messages: {
    de: { subject: 'Ihr Anmeldelink', note: 'Diese E-Mail können Sie ignorieren.' },
    fr: { subject: 'Votre lien de connexion', title: 'Connexion' },
  },
  // Escape hatch for copy that needs variables of its own.
  translate: ({ key, language, defaultText, variables }) => {
    if (key !== 'body' || language !== 'fr') return undefined // keep the default
    return `Bonjour ${variables.recipientName ?? ''}, connectez-vous à ${variables.productName}.`
  },
}
```

`messages` is applied first, key by key (a region-specific entry such as
`'de-AT'` wins over `'de'`), then `translate` runs for every text —
`defaultText` is the effective value after `messages` and `variables` are
already substituted, so a translator can stay partial. Both can also be set per
context.

The admin UI has the same escape hatch in Payload's own shape: the plugin merges
its strings into the languages your app configured (`i18n.translations`), and
your own strings win per key.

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

`oauth.allowUser` runs for a brand-new account (with `user = { email }`) before
it is created, and again for the resolved user before a session is issued, so a
denied login never leaves an account behind. Distinguish the two calls by the
presence of `user.id` (absent for the prospective user), and keep the guard
side-effect free.

PKCE (`S256`) is used where the provider supports it. The `code_verifier` is
carried in the signed but not encrypted `state` JWT, so it is readable by anyone
who sees the callback URL; the protection against a stolen code comes from the
provider's `client_secret` requirement and the nonce cookie that binds the
`state` to the initiating browser.

**Breaking (Facebook):** Facebook returns no `email_verified` claim, so its
profiles are now treated as `emailVerified = false`. Facebook logins can no
longer create accounts or link by email; only identities already stored in
`socialAccounts` can sign in. Previously (v0.2.0) the email was assumed
verified.

**Linking by email is opt-in.** A provider login whose verified email matches an
existing account does **not** attach the provider identity to it unless
`oauth.linkByEmail: true`. Trusting `email_verified` is a known takeover vector
(recycled addresses, workspace domains), so by default only identities that are
already linked — by an admin or a migration — can sign in through OAuth. When
you do enable it, the identity is written to the account only **after** the
access rules and `oauth.allowUser` accepted the login; a denied login leaves no
link behind. The `socialAccounts` field is read-only over REST (field-level
access), so a user cannot plant a provider id in their own document.

#### Microsoft Entra ID

Sign in with a work or school account through the Microsoft identity platform
(OAuth 2.0 authorization code flow with OpenID Connect, v2.0 endpoints). It is a
third provider next to Google and Facebook and uses the same machinery: PKCE,
the browser-bound `state` cookie, no automatic account creation and the access
rules before any link is written.

```ts
enableOAuth: true,
oauth: {
  providers: {
    microsoft: {
      clientId: process.env.MICROSOFT_OAUTH_CLIENT_ID!,
      clientSecret: process.env.MICROSOFT_OAUTH_CLIENT_SECRET!,
      tenantId: process.env.MICROSOFT_OAUTH_TENANT_ID!, // tenant ID (GUID) or verified domain
      // linkByEmail: true, // opt in for this provider only, see below
    },
  },
},
```

**Register the app** in the Microsoft Entra admin center (App registrations):

1. _New registration_. Supported account types: **Accounts in this
   organizational directory only** (single tenant).
2. Redirect URI, platform **Web**:
   `https://<your-host>/api/auth/oauth/microsoft/callback` (the path follows
   Payload's `routes.api`; for local development
   `http://localhost:3000/api/auth/oauth/microsoft/callback`).
3. _Certificates & secrets_: create a client secret and use its **value** as
   `MICROSOFT_OAUTH_CLIENT_SECRET` (it is shown once, and expires).
4. _API permissions_: Microsoft Graph, **delegated**: `openid`, `profile`,
   `email`. These need no admin consent. The plugin requests the scopes
   `openid profile email` and does not request `offline_access`.
5. Copy the _Application (client) ID_ and the _Directory (tenant) ID_ into
   `MICROSOFT_OAUTH_CLIENT_ID` and `MICROSOFT_OAUTH_TENANT_ID`.
6. Optional, only for the `xms_edov` rule below: _Token configuration_, add the
   optional claim `xms_edov` to the **ID token**.
7. Strongly recommended: add the optional claim `acct` to the **ID token**.
   Without it, guest rejection cannot be guaranteed (see _Guest accounts_
   below).

| Env var                         | Purpose                                     |
| ------------------------------- | ------------------------------------------- |
| `MICROSOFT_OAUTH_CLIENT_ID`     | Application (client) ID.                    |
| `MICROSOFT_OAUTH_CLIENT_SECRET` | Client secret value.                        |
| `MICROSOFT_OAUTH_TENANT_ID`     | Tenant ID (GUID) or verified tenant domain. |

**Tenant.** `common`, `organizations` and `consumers` are **rejected at
startup**: they would let accounts from any organization (or personal Microsoft
accounts) reach your callback, and the e-mail rules below could not tell them
apart from your own staff. A missing tenant also fails at startup when the
client ID and secret are set. Use the GUID: only a GUID lets the plugin require
that the token's `tid` equals your tenant. A domain works, but then the plugin
can only check that the token's issuer matches its own `tid`. The signing keys
are fetched from the tenant-specific keys endpoint
(`https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys`). Apps with a
custom signing key (claims-mapping policy) are not supported.

**What the plugin validates.** The identity comes from the `id_token` returned
by the token endpoint (back-channel, with your client secret). It is verified
anyway, with the `jose` dependency the plugin already uses: RS256 signature
against the tenant's published keys, `iss` =
`https://login.microsoftonline.com/<tid>/v2.0`, `aud` = your client ID,
`exp`/`nbf` (60 s tolerance), `tid` (equal to the configured GUID, never the
personal-account tenant), and the OpenID Connect `nonce`, which is derived from
the browser-bound state nonce. Any failure is a plain `oauth_failed` redirect (a
rejected B2B guest gets `guest_not_allowed`, see _Guest accounts_).

**Identity and e-mail.** Accounts are linked by the stable `<tid>.<oid>`
identity, never by e-mail. For matching and for the access rules the plugin uses
only the `email` claim. It does **not** fall back to `preferred_username` or
`upn`: Microsoft documents them as mutable and not suitable for authorization.
Microsoft documents the `email` claim the same way ("not guaranteed to be
correct", mutable, never for authorization), so the plugin treats it as
**unverified** unless the token carries the optional claim `xms_edov: true`. Per
the
[optional claims reference](https://learn.microsoft.com/entra/identity-platform/optional-claims-reference)
`xms_edov` is a boolean that is only returned when the `email` claim is present;
its value says whether the owner of the address's domain was verified. Tenant
membership alone is **not** enough, also not with a GUID-pinned tenant: an
administrator can set a member's `mail` to any address. Enable the `xms_edov`
optional claim (registration step 6) if you want to link or create accounts.

The verified flag gates linking by e-mail **and** `oauth.autoCreateUsers`; the
access rules (`access.allowedDomains` etc.) run against the same address.

An unverified address can still sign in to an account that is already linked,
but it can never create or link an account. A linked identity also signs in when
the token has no `email` claim (the stored address of the account feeds the
access rules); linking or creating an account needs an `email` claim, so users
need a mail attribute in Entra first. Unknown users get the same generic
`not_allowed` redirect as with the other providers.

For a login that matches an already linked identity, the access rules use the
**stored** e-mail of the local account, unless the token's address is verified
(`xms_edov: true`). An unverified `email` claim never changes what the access
rules see.

**Guest accounts.** B2B guests are **rejected by default**
(`oauth.providers.microsoft.allowGuests: false`; set `true` to accept them).
With `allowGuests` off, the plugin treats a token as a guest (fail closed) when

- the optional claim `acct` is present and not `0` (Microsoft: `0` for a member
  of the tenant, `1` for a guest), **or**
- the `idp` claim is present and does not name the token's own tenant. Per the
  [ID token claims reference](https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference)
  `idp` is identical to `iss` unless the account is not in the issuer's tenant
  (guests, or personal accounts such as `live.com`); if `idp` is absent, `iss`
  applies. The plugin accepts `idp` equal to the issuer, or a Microsoft STS URL
  (e.g. `https://sts.windows.net/<tid>/`) for the token's own `tid`; anything
  else is a guest.

**`acct` is required for reliable detection.** Microsoft only emits `idp` for
guests in some scenarios ("emitted in federated domain scenarios involving
guests users and should always be sent in managed domain scenarios"), so a token
with neither `acct` nor `idp` cannot be classified. Such a login is
**accepted**, and the plugin logs a warning once per process on the first such
login ("neither the acct nor the idp claim ... guests are NOT rejected"). Add
`acct` to the ID token (registration step 7) so that guest rejection is
dependable; do not rely on it otherwise. Combine it with the access rules
(`access.allowedDomains` etc.) when guests must never get in.

A rejected guest is redirected to `/login?error=guest_not_allowed` (the login
form shows its generic error text) and the plugin logs a warning (not an error)
with how the guest was detected (`acct` or `idp`), never claim values.

**Troubleshooting `email_missing` / `email_unverified`.** On these failures the
plugin logs which relevant claims the ID token carried, as names only
(`hasEmail`, `hasXmsEdov`, `hasAcct`, `hasIdp`), never claim values, plus a
`reason`: `provider_email_missing` (the token has no `email` claim), or
`linked_user_without_stored_email_and_unverified_provider_email` (the identity
is linked, but the local account has no stored e-mail and the token's address is
unverified, so it is not used; set the e-mail on the local account or enable
`xms_edov`). Both end in the `email_missing` redirect.

- `hasEmail: false`: the Entra user has no `mail` attribute (no mailbox). The
  `email` claim is only issued when the user has one; set it on the user in
  Entra. The `email` scope is requested by the plugin.
- `hasEmail: true, hasXmsEdov: false` with `email_unverified`: the address is
  treated as unverified. Add the optional claim `xms_edov` to the ID token
  (Token configuration). Microsoft only returns it when the `email` claim is
  present and the domain is verified for the tenant.

**Linking by e-mail, per provider.** `oauth.linkByEmail` is global and `false`
by default. `oauth.providers.<name>.linkByEmail` overrides it per provider. For
**Microsoft the global flag does not apply** (fail closed): only an explicit
`oauth.providers.microsoft.linkByEmail: true` enables linking there, so an app
that opted in for Google does not silently trust Microsoft addresses. It still
requires `xms_edov: true`. Trade-off: with `true`, anybody who can set the
`email` of a user in your tenant (tenant administrators, or a directory sync
that is not under your control) can take over the local account with that
address. Enable it only for a tenant you own and administer, keep the access
rules (`access.allowedRoles` etc.) in place, and prefer linking identities by
hand. The identity is written only after the access rules and `oauth.allowUser`
accepted the login.

**Admin login button.** `Sign in with Microsoft` (German:
`Mit Microsoft anmelden`) with Microsoft's unaltered four-square logo, shown
when the provider is configured and listed in `adminUI.oauthProviders` (default:
every configured provider). Microsoft's branding guidelines suggest adding the
words "work or school account" next to the button; override
`payloadAuthPlugin:oauth.signInWithMicrosoft` through `config.i18n.translations`
if you want that.

Upgrading from 0.2.x: see [Migration from 0.2.0](#migration-from-020). Nothing
changes unless you configure the Microsoft provider; existing `socialAccounts`
entries are untouched.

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

Payload's own session endpoints keep working unchanged: `/api/users/me`,
`/api/users/refresh-token` (access rules enforced), `/api/users/logout`. Its
password endpoints (`/api/users/login`, `/forgot-password`, `/reset-password`,
`/first-register`) answer `403` unless `passwordLogin.enabled` is set.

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
therefore never overrides `strategies`, and it **refuses to start** if your
users collection sets `auth.disableLocalStrategy` — it will not silently replace
that choice. Payload still requires a password when a user is created;
passwordless accounts get a random secret via `generateUnusablePassword()`.

**Password endpoints are closed by default.** Keeping the strategy registered
would normally also keep Payload's email+password login, password reset and
first-user registration reachable. The plugin therefore rejects them with `403`
unless you set `passwordLogin: { enabled: true }`, and `forgot-password` sends
no mail in that state. With password login enabled, every password login and
reset still runs through the access rules, and `forgot-password` is rate limited
per address and per IP so it cannot be used to flood an inbox past the magic
link send budget.

**Plugin-managed user fields are not writable over REST.** `socialAccounts`,
`lastLoginAt` and `lastLoginIp` deny field-level `create`/`update` for everyone,
and a user cannot change their own `applicationContext`. `admin.readOnly` alone
is only a UI hint: in an app that lets users update their own document it would
let a user plant a provider id in `socialAccounts` and divert someone else's
provider login into their own account.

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
- Set `rateLimit.clientIpHeaders` to the header **your** edge overwrites
  (`['x-vercel-forwarded-for']` on Vercel, `['cf-connecting-ip']` behind
  Cloudflare, …) or to `[]` to trust none. The plugin does not detect your
  platform; it warns once on startup while you rely on the implicit default.
- Leave `passwordLogin.enabled` off unless you want a password fallback.
- On a non-MongoDB adapter read
  [_Non-MongoDB databases_](#non-mongodb-databases): the single-use and rate
  limit guarantees are weaker there, and nothing but
  [`cleanupExpiredAuthRecords`](#non-mongodb-databases) expires the rows.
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
- **A lost role loses the sessions it granted — on every refresh path.** A
  `beforeOperation` hook on the users collection re-checks the access rules on
  _every_ refresh: the plugin's `/api/auth/refresh` and Payload's own
  `/api/users/refresh-token` (the endpoint the admin panel's `autoRefresh`
  calls) both end in Payload's refresh operation, so both are covered. A user
  who no longer passes gets `401` and **all** their sessions are revoked, even
  when the data changed behind the plugin's back. On top of that an
  `afterChange` hook clears the `sessions` array the moment roles, email,
  application context or any field listed in `access.revokeSessionsOnFields`
  change — whoever makes the change (an admin in the admin panel, REST, the
  Local API with `overrideAccess: false`) and even though Payload hides
  `sessions` from everyone but the owner of the document.
  `access.revokeSessionsOnAccessChange: false` turns the hook off (the refresh
  check stays).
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
  create an account — and the access rules run _before_ the account is created
  (or an identity is linked, see `oauth.linkByEmail`), so a rejected login
  leaves nothing behind.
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
- **Only trust forwarded headers your edge overwrites.** The default is the
  right-most `x-forwarded-for` entry (the one the closest proxy appended), not
  the client-claimed first one, and the plugin warns once on startup while that
  implicit default is in use. If nothing in front of your app controls those
  headers, set `clientIpHeaders: []` — every client then shares one bucket,
  which is safer than an unlimited per-request budget. Requests without a usable
  IP always share that one bucket; the `User-Agent` is never a key. If the
  counter store fails, the limiter degrades to a per-instance in-memory window
  instead of allowing everything.
- **Timing is padded, not eliminated.** `magicLink.minResponseMs` (default 1200
  ms) answers both the sent and the rejected paths no earlier than the floor.
  That removes the difference while your mail provider is faster than the floor;
  a slow provider still leaks timing. Send mail through a queue if address
  enumeration is part of your threat model.
- **Atomicity is verified on MongoDB only.** Single-use consumption relies on
  `payload.db.updateOne({ where })` matching atomically, and the rate limiter on
  an atomic `findOneAndUpdate`; both are implemented and tested on
  `@payloadcms/db-mongodb`. On any other adapter they are read-then-write, and
  the plugin logs a startup warning saying so (see
  [_Non-MongoDB databases_](#non-mongodb-databases)). TTL cleanup of expired
  records is a MongoDB index; every other adapter needs
  `cleanupExpiredAuthRecords` on a schedule.
- **Log hygiene.** Log lines refer to addresses by a truncated keyed hash (HMAC
  with a key derived from `payload.secret`), not the raw value — it cannot be
  reversed by hashing candidate addresses. `lastLoginIp` intentionally records
  the resolved client IP, so treat it as a hint rather than as proof.

## Migration from 0.2.0

v0.3.0 is a **breaking release**. This table compares against the published
**0.2.0** only.

| In 0.2.0                                                                                                                                                                                                                                                                                                                   | In 0.3.0                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The plugin set `disableLocalStrategy: true` and installed its own `payload-auth` strategy; sessions lived in a custom `sessions` collection with an access + a refresh cookie, signed with the raw `PAYLOAD_SECRET`.                                                                                                       | Native Payload sessions: Payload's local strategy, `sessions` array on the user, one `payload-token` cookie signed with `payload.secret`. Payload's own refresh, logout and `/api/users/me` work. All existing users are signed out once.                                                                                                                 |
| Payload's email+password login, `forgot-password`, `reset-password` and first-user registration were unavailable (`disableLocalStrategy`).                                                                                                                                                                                 | The local strategy is registered (native sessions need it), so these endpoints are **rejected with `403` by default** to keep 0.2.0's behaviour. Opt back in with `passwordLogin: { enabled: true }`. See the note below.                                                                                                                                 |
| An app that set `auth.disableLocalStrategy` itself was overridden without notice.                                                                                                                                                                                                                                          | The plugin **throws at startup** with a message naming `passwordLogin`. Remove the setting.                                                                                                                                                                                                                                                               |
| The plugin added its own `email` field and no password fields (local strategy off).                                                                                                                                                                                                                                        | Payload injects `email`, `salt`, `hash` and `sessions` itself (local strategy on). Payload requires a password on create: use `generateUnusablePassword()` for passwordless accounts. On a SQL adapter this is a schema migration.                                                                                                                        |
| `sessionsCollectionSlug`, `sessionCleanup`, `contexts.<name>.sessionLifetime`, `tokens.defaultSessionLifetime`, the `cleanup-expired-sessions` job                                                                                                                                                                         | Removed. Session lifetime is `tokens.accessTokenLifetime` (Payload's `auth.tokenExpiration`). Left-over documents in a `sessions` collection can be dropped.                                                                                                                                                                                              |
| `tokens.accessTokenLifetime` default `900` (15 min) for the access token, refreshed through a 7-day refresh cookie.                                                                                                                                                                                                        | Default **`7200`** (2 h) — Payload's own default — and it is the lifetime of the whole session token. Combine with `admin.autoRefresh: true` for long-lived sessions (e.g. `90 * 24 * 60 * 60`).                                                                                                                                                          |
| No access rule configured: every existing user could log in.                                                                                                                                                                                                                                                               | **Every login is denied** until `access.isAllowed` / `allowedRoles` / `allowedDomains` is configured, or `access.allowAllExistingUsers: true` is set deliberately. A startup error names the options.                                                                                                                                                     |
| No `access` option: nothing restricted who could use a flow beyond "an account exists".                                                                                                                                                                                                                                    | `access.*` is enforced on **every** session-issuing path, including Payload's own password login/reset and **both** refresh endpoints (`/api/users/refresh-token` and `/api/auth/refresh`). A lost role revokes the sessions.                                                                                                                             |
| `magicLink.autoCreateUsers` default `true`.                                                                                                                                                                                                                                                                                | Default **`false`**.                                                                                                                                                                                                                                                                                                                                      |
| `enableOAuth` default `true`.                                                                                                                                                                                                                                                                                              | Default **`false`**.                                                                                                                                                                                                                                                                                                                                      |
| OAuth created an account for every verified provider email and linked the identity to any existing account with the same email.                                                                                                                                                                                            | `oauth.autoCreateUsers` (default `false`) and `oauth.linkByEmail` (default `false`): only already linked identities sign in unless you opt in, and a link is written after the access rules accepted the login. Existing `socialAccounts` links keep working. PKCE and a browser-bound `state` are new.                                                   |
| New in 0.3.0: the `microsoft` OAuth provider, and `oauth.providers.<name>.linkByEmail`.                                                                                                                                                                                                                                    | Opt-in, defaults unchanged (`oauth.linkByEmail` stays `false` and does **not** apply to Microsoft). **Startup error** if `MICROSOFT_OAUTH_CLIENT_ID`/`_SECRET` are set while `enableOAuth` is on and the tenant is missing or `common`/`organizations`/`consumers`: set `MICROSOFT_OAUTH_TENANT_ID` to a tenant GUID or domain, or unset the credentials. |
| `socialAccounts`, `lastLoginAt`, `lastLoginIp`, `applicationContext` writable by any user who may update their own document.                                                                                                                                                                                               | Field-level access: `socialAccounts`, `lastLoginAt`, `lastLoginIp` cannot be written over REST; a user cannot change their own `applicationContext`.                                                                                                                                                                                                      |
| Any authenticated user could `POST /api/webauthn-credentials` with a foreign `user` id.                                                                                                                                                                                                                                    | The passkey and the other internal collections deny every REST operation; credentials are only written by `register-verify`, bound to the session user.                                                                                                                                                                                                   |
| Magic link: JWT, one-time flag stored on the session document, address-specific limit of 5 per 15 min per IP answered `429`, in-memory counters.                                                                                                                                                                           | Hashed single-use record, bound to the account email, re-checked on click. Database-backed limiter (new `auth-rate-limits` collection): per IP **and** per address (generic `200`, no existence oracle). Links keep their original expiry — never extended.                                                                                               |
| Passkey challenge in a signed JWT (`challengeToken` in the responses and requests).                                                                                                                                                                                                                                        | Server-side single-use challenge in `webauthn-challenges` plus an HttpOnly challenge cookie. Responses no longer contain `challengeToken`; the shipped components handle it.                                                                                                                                                                              |
| `userVerification: 'preferred'`, no step-up, no passkey limit, `webauthn` options: `canManageUser` only.                                                                                                                                                                                                                   | `userVerification: 'required'`; registration needs a session younger than `webauthn.registrationMaxSessionAgeSeconds` (10 min, else `401 { code: 'reauth_required' }`); `webauthn.maxPerUser` (20); `promptAfterLogin`, `promptReminderDays`. `canManageUser` may be async and must return exactly `true`.                                                |
| The `rpID` option was effectively ignored; the rpID came from the request host.                                                                                                                                                                                                                                            | A configured `rpID` **wins**, accepts apex + subdomains; origins outside it are reported on `onInit`.                                                                                                                                                                                                                                                     |
| `serverURL` fell back to `http://localhost:3000`.                                                                                                                                                                                                                                                                          | **Throws in production** (`NODE_ENV=production`) when neither `serverURL` nor `NEXT_PUBLIC_SERVER_URL` is set.                                                                                                                                                                                                                                            |
| Client IP = first `x-forwarded-for` entry (client-claimed), no configuration.                                                                                                                                                                                                                                              | `rateLimit.clientIpHeaders` (default `['x-forwarded-for']`, **right-most** entry, `forwardedForIndex`). Requests without a trusted IP share one bucket. Nothing is auto-detected: on Vercel set `['x-vercel-forwarded-for']` yourself.                                                                                                                    |
| Payload's password lockout (`maxLoginAttempts`/`lockTime`) had no effect: the local strategy was disabled, so the lock was neither enforced nor cleared on any login path.                                                                                                                                                 | Passkey/magic link/OAuth ignore Payload's password lock and clear it by default; `accountLockout.blockPasswordlessLogins: true` makes them honour it (new, opt-in).                                                                                                                                                                                       |
| 0.2.0 had no role matching at all (no `access` option).                                                                                                                                                                                                                                                                    | **New:** `access.allowedRoles` / `access.roleFields` match roles, populated role documents are read through `access.roleDocumentKeys` (default `['slug', 'id']`, the id always included). Apps whose roles collection stores the name elsewhere must list the field.                                                                                      |
| English-only emails and admin UI strings; fire-and-forget mail send.                                                                                                                                                                                                                                                       | German + English emails (`email.messages` / `email.translate` to reword or add languages) and admin UI through Payload's i18n (merged into the languages your app configured); mail is awaited so serverless runtimes cannot drop it.                                                                                                                     |
| Exports `signAccessToken`, `verifyAccessToken`, `generateDeviceFingerprint`, `createSession`, `invalidate*Session*`, `cleanupExpiredSessions`, `buildSessionsCollection`, `buildAuthCookieHeader`, `buildClearCookieHeader`, `generateSecureToken`, `buildDefaultMagicLinkEmail`, `AUTH_STRATEGY_NAME`, `DEFAULT_SESSION*` | Removed. Use `issuePayloadSession` / `revokePayloadSession` / `revokeAllPayloadSessions` and `buildMagicLinkEmail`. New helpers: `cleanupExpiredAuthRecords`, `evaluateAccess`, `generateUnusablePassword` and friends.                                                                                                                                   |
| `@simplewebauthn/*` and `jose` dependencies only.                                                                                                                                                                                                                                                                          | New **peer** dependencies `@payloadcms/translations` and `@payloadcms/next` (both installed with Payload), and the supported Payload range is now `^3.60.0` (was `^3.0.0`). No new runtime dependencies.                                                                                                                                                  |

### Password login

0.2.0 had no password endpoints at all. 0.3.0 keeps that default but must keep
Payload's local strategy registered, so `/api/<users>/login`,
`/forgot-password`, `/reset-password` and `/first-register` are answered with
`403` by a `beforeOperation` hook until you set
`passwordLogin: { enabled: true }`. Enabling it is a deliberate decision: every
password login still passes the access rules, and `forgot-password` is rate
limited per address and IP, but users can then set a password and sign in
without a passkey or a magic link.

Create your first admin through a seed script, a migration or the Local API
(`payload.create({ collection: 'users', data: { email, password: generateUnusablePassword(), role: 'admin' } })`);
the public first-user registration page is closed while password login is off.

With `adminUI.enabled` (the default) and password login off, the plugin also
cleans up Payload's admin UI, which renders the password form whenever the local
strategy is registered:

- the email + password form and its "Forgot password?" link on the login view
  are hidden with a stylesheet injected through `admin.components.beforeLogin`
  (the markup stays in the page — the `403` guard is what actually protects the
  endpoints);
- the `forgot` and `createFirstUser` admin views are replaced by a short notice
  with a link back to the login view. Views your app configured itself under
  those keys are left alone.

On an empty database Payload still redirects the admin panel to
`/admin/create-first-user`; that page now explains how to bootstrap instead of
showing a form whose submit would answer `403`. With `adminUI.enabled: false`
the plugin does not touch the admin UI at all.

**Known limitations of that clean-up.** Two pieces of Payload's password UI are
not replaced and can still be reached while password login is off; both lead
nowhere, and the `403` guard keeps them harmless:

- the `/admin/reset/:token` page. Without a forgot-password email nobody has a
  token, so the page is practically unreachable;
- the "Change password" button on a user's account and edit view. Payload shows
  it whenever the local strategy is registered; a password set that way cannot
  be used to sign in (`403`).

### Also

- On MongoDB the plugin creates TTL indexes on `expiresAt` in its three
  short-lived collections on `onInit`. Payload's field config cannot express
  `expireAfterSeconds`, so the indexes are created directly on the mongoose
  adapter, and queries filter on `expiresAt` as well, meaning a delayed sweep
  can never resurrect an expired record. **On any other adapter** nothing
  expires those rows — schedule
  [`cleanupExpiredAuthRecords`](#non-mongodb-databases) — and the single-use and
  rate limit guarantees are weaker (a startup warning says so).
- The plugin no longer _adds_ languages to `config.i18n`. It merges its German
  and English strings into the languages your app already supports (English copy
  for any other language), and your own `i18n.translations` win per key. An app
  that configured no i18n keeps Payload's English-only default.
- **Carry your old WebAuthn rpID over 1:1.** Passkeys are scoped to the rpID
  they were registered for. If your previous setup used an apex domain while
  users reach the app on `www.example.com`, set `rpID: 'example.com'` and list
  both origins in `allowedOrigins`. Because a configured `rpID` now wins over
  the request host, existing credentials keep working. Changing the rpID after
  cutover would invalidate every passkey.
- **Set an access rule before you upgrade.** Without one, the plugin denies all
  logins (that is the point). For relationship roles that means
  `access: { allowedRoles: ['admin', 'editor'], roleFields: ['roles'] }`.
- **Roles are now read with `depth: 1`** (and can be customized with
  `access.resolveRoles`), so relationship roles work — including for Payload's
  own password login. A populated role document is matched by `slug` and id by
  default; list the field your roles collection uses in
  `access.roleDocumentKeys` (`['name']`, `['slug', 'name']`, …). Nothing to
  change if you use a plain `select` role.
- **Set `rateLimit.clientIpHeaders`** for your deployment (see _Rate limiting_);
  otherwise the plugin warns once on startup and uses the default
  `['x-forwarded-for']`.
