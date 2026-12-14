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

## Hardening found in an independent review of this PR

- Payload's own email+password login and password-reset flow bypassed the new
  role/domain allowlist (a `viewer` could reset a password and get a session). A
  `beforeLogin` hook now applies `evaluateAccess` to every login, including
  those paths and the plugin's own flows.
- OAuth `state` is now bound to the browser through a short-lived HttpOnly nonce
  cookie, closing a login-CSRF hole where an attacker's callback URL could sign
  a victim into the attacker's account.
- Every authenticated handler verifies that `req.user.collection` is the
  plugin's users collection, so two auth collections with numeric ids can no
  longer be confused.
- The magic link request endpoint applies a response-time floor
  (`magicLink.minResponseMs`), because the awaited email send made the generic
  response a timing oracle for account existence.
- Client IP resolution is configurable (`rateLimit.clientIpHeaders`,
  `rateLimit.forwardedForIndex`) and defaults to the right-most
  `x-forwarded-for` entry instead of the client-claimed first one, so per-IP
  limits can no longer be bypassed by rotating a forwarded header.
- Magic link and OAuth `state` tokens are signed with a key derived from
  `payload.secret` rather than the raw environment variable.
- The limiter no longer writes counters when it is disabled, and degrades to a
  per-instance in-memory window instead of failing open when the counter store
  is unavailable.
- Log lines reference email addresses by a truncated hash; the login components
  strip the single-use `?token=` from the address bar.

## Tests

181 unit and integration tests, including: foreign-credential attach rejected,
replayed registration/assertion rejected, expired and already-used magic link
rejected, enumeration-safe responses (unit + real Payload), database rate
limiting, role restrictions, session/cookie parity with a native login,
refresh/logout against real Payload endpoints, TTL indexes, and REST access
denied on every internal collection.
