---
'@trieb.work/payload-auth-pwless': minor
---

# 0.3.0 — production hardening and frictionless admin login

This release closes five security/session problems of 0.2.0 and adds the
"frictionless login" feature set. It contains **breaking changes**; see the
migration table in the README.

## Security fixes

- **Foreign credentials can no longer be attached to another account.** The
  `webauthn-credentials` collection now denies `create`/`read`/`update`/`delete`
  over the generic API for everyone (it was: any authenticated user) and locks
  `user`, `credentialID`, `publicKey`, `transports` and the device metadata on
  the field level. Registration always binds the credential to the authenticated
  session user and ignores any `userId` from the request body.
- **Registration is closed by default.** `magicLink.autoCreateUsers` defaults to
  `false` and `enableOAuth` defaults to `false`; OAuth never creates accounts
  unless `oauth.autoCreateUsers` is explicitly enabled, and an unverified
  provider email can no longer be used to take over an existing account. New
  `access.allowedRoles` / `access.allowedDomains` allowlists (empty = every
  existing user) gate magic link requests, passkey registration and passkey
  logins.
- **Sessions no longer die after ~15 minutes.** The plugin signs with
  `payload.secret` (Payload's own derivation), uses the users collection's
  `auth.tokenExpiration`, appends the `sid` to the user's `sessions` array and
  sets the `payload-token` cookie with Payload's cookie helper. It no longer
  overrides `auth.strategies` and no longer disables the local strategy. Refresh
  (`/api/users/refresh-token`, `/api/auth/refresh`) and logout
  (`/api/users/logout`, `/api/auth/logout`, plus the new `/api/auth/logout-all`)
  now work because they are Payload's own implementations.
- **Rate limiting actually limits.** Replaced the per-instance in-memory `Map`
  (keyed by the full request URL, so `?x=<random>` produced a fresh counter)
  with database-backed fixed windows in a TTL collection, with atomic
  increments, per address _and_ per IP, for magic link requests, magic link
  verification, passkey challenges, passkey logins and passkey registration.
- **Account enumeration is gone.** Magic link requests answer identically for
  existing, unknown and disallowed addresses and for internal failures, and
  passkey login takes no email address at all.
- **Host header poisoning is gone.** Magic link URLs and OAuth redirects are
  built from `serverURL`/`allowedOrigins`, never from `Host`/`X-Forwarded-Host`.
- **Replay is gone.** WebAuthn challenges live in a collection, are consumed
  atomically and are bound to the browser through an HttpOnly challenge cookie;
  magic link tokens are single-use and stored hashed. Signature-counter
  regressions and `userHandle` mismatches are rejected.
- OAuth gained PKCE (`S256`) and a signed, provider-bound `state`; the agent
  login secret is compared in constant time; email sending is awaited instead of
  fire-and-forget.

## Features

- **Magic link login** with one-time, hashed-at-rest tokens, a configurable
  validity (default 15 min), role/domain allowlists and enumeration-safe
  responses.
- **Branded transactional emails** (magic link + "new passkey added" security
  notification): responsive HTML with inline CSS, plain-text alternative,
  configurable logo, primary colour, product name, footer text and locale, in
  German and English, sent through `payload.sendEmail`.
- **Easy passkey adding**: a dismissible "add a passkey for this device?" prompt
  after login (remembered per device), a passkey section in the account page to
  add/list/rename/remove passkeys, and conditional UI / passkey autofill on the
  login screen. Usernameless login is unchanged.
- **German and English admin UI** through Payload's own i18n mechanism
  (`payloadAuthPlugin` namespace, overridable by the app), with localized field
  labels.
- **Sign out everywhere** (`/api/auth/logout-all`).

## Tests

181 unit and integration tests, including: foreign-credential attach rejected,
replayed registration/assertion rejected, expired and already-used magic link
rejected, enumeration-safe responses (unit + real Payload), database rate
limiting, role restrictions, session/cookie parity with a native login,
refresh/logout against real Payload endpoints, TTL indexes, and REST access
denied on every internal collection.
