---
'@trieb.work/payload-auth-pwless': minor
---

# 0.3.0 — native sessions, access rules and a hardened passwordless stack

A security release. It replaces the plugin's own session handling with Payload's
native sessions, adds access rules that apply to **every** way of obtaining a
session, and closes the 0.2.0 weaknesses listed below. It contains **breaking
changes**: read "Upgrading from 0.2.0" in the README, which compares against the
published 0.2.0 only.

## Breaking changes

- **Native Payload sessions.** The custom `sessions` collection, the
  `payload-auth` strategy and the access + refresh cookie pair are gone. A
  session is a Payload session: `payload.secret`, `auth.tokenExpiration`, the
  user's `sessions` array and one `payload-token` cookie. Everyone is signed out
  once. `sessionsCollectionSlug`, `sessionCleanup`, `contexts.*.sessionLifetime`
  and `tokens.defaultSessionLifetime` are removed; `tokens.accessTokenLifetime`
  now defaults to `7200`.
- **The local strategy is registered** (native sessions need it). Payload's
  email+password login, `forgot-password`, `reset-password` and first-user
  registration are rejected with `403` by default, which is what 0.2.0's
  `disableLocalStrategy: true` did; `passwordLogin: { enabled: true }` opts in.
  An app that sets `auth.disableLocalStrategy` itself now fails at startup
  instead of being overridden. While password login is off, the admin login view
  hides Payload's password form and the forgot-password and create-first-user
  views show a notice instead; create the first user with a seed script, a
  migration or the Local API.
- **No access rule means no login.** Configure `access.isAllowed`,
  `access.allowedRoles` or `access.allowedDomains`, or opt in to
  `access.allowAllExistingUsers: true`.
- `magicLink.autoCreateUsers`, `enableOAuth` and `oauth.autoCreateUsers` default
  to `false`; `oauth.linkByEmail` (new) defaults to `false`.
- `serverURL` (or `NEXT_PUBLIC_SERVER_URL`) is required in production.
- A configured `rpID` wins over the request host.
- Removed exports: `createSession`, `invalidateSession`, `signAccessToken`,
  `verifyAccessToken`, `buildAuthCookieHeader`, `AUTH_STRATEGY_NAME`, … — see
  the README for the replacements.
- **Minimum Payload version is 3.60.0.** The peer ranges of `payload` and
  `@payloadcms/ui` rise from `^3.0.0` to `^3.60.0`, and
  `@payloadcms/translations` and `@payloadcms/next` are new peer dependencies
  (`^3.60.0`; both ship with every Payload admin panel). Native sessions need
  the helpers from `payload/shared`, and the notices that replace the
  forgot-password and create-first-user views rely on `views.<key>` overrides of
  built-in views, which `@payloadcms/next` ignores before 3.60.0.

## Security

- **Access rules on every path.** `access.isAllowed` / `allowedRoles` /
  `allowedDomains` gate magic link request and verify, passkey login and
  registration, OAuth, Payload's own password login and reset, and **both**
  refresh endpoints. Payload's native `/api/users/refresh-token` — the one the
  admin panel's `autoRefresh` calls — re-checks the rules on every refresh and
  revokes the user's sessions on a denial. Roles, email, application context and
  `access.revokeSessionsOnFields` clear the sessions when they change — whoever
  makes the change, including another admin in the admin panel or a Local API
  call with `overrideAccess: false`.
- **Foreign credentials can no longer be attached to another account.** The
  `webauthn-credentials` collection denies the generic API; registration binds
  the credential to the session user and requires a recent authentication
  (`webauthn.registrationMaxSessionAgeSeconds`).
- **Plugin-managed user fields are write-protected.** `socialAccounts`,
  `lastLoginAt`, `lastLoginIp` and a user's own `applicationContext` cannot be
  written over REST, so a user cannot plant a provider identity in their own
  document.
- **OAuth** uses PKCE and a browser-bound `state`, never creates accounts unless
  `oauth.autoCreateUsers` is set, and attaches a provider identity to an
  existing account by email only with `oauth.linkByEmail` — and only after the
  access rules accepted the login.
- **Rate limiting actually limits.** Database-backed fixed windows (atomic on
  MongoDB) per address and per IP for magic link, passkey and `forgot-password`
  requests. Requests without a trusted IP share **one** constant bucket; the
  `User-Agent` is never a key. The client IP headers are configured
  (`rateLimit.clientIpHeaders`), never guessed from the environment.
- **Magic links** are single use, stored hashed, bound to the account email and
  re-checked on click. The per-address send budget never extends or revives a
  link. Responses are identical for existing, unknown and disallowed addresses.
- **WebAuthn** challenges are server-side, single use and bound to the browser
  through an HttpOnly cookie; counter regressions and `userHandle` mismatches
  are rejected; `userVerification` defaults to `required`.
- Magic link URLs and OAuth redirects come from `serverURL`/`allowedOrigins`,
  never from `Host`; email, brand color and log references are escaped,
  validated and keyed-hashed respectively.

## Features

- Branded German/English transactional emails (`email.messages` /
  `email.translate` reword them or add languages).
- Admin UI: passkey prompt after login, passkey management, conditional-UI
  autofill, German/English through Payload's i18n (merged into the languages the
  app already supports).
- Sign out everywhere (`/api/auth/logout-all`), `cleanupExpiredAuthRecords()`
  for adapters without TTL indexes, the admin components follow `routes.api`.

## Notes

- Atomic single-use consumption and rate limit counters are verified on MongoDB
  only; other adapters get a startup warning.
- No new runtime dependencies.
