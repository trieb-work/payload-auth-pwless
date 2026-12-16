# @trieb.work/payload-auth-pwless

## 0.3.0

### Minor Changes

- e1bf30d: # 0.3.0 — native sessions, access rules and a hardened passwordless
  stack

  A security release. It replaces the plugin's own session handling with
  Payload's native sessions, adds access rules that apply to **every** way of
  obtaining a session, and closes the 0.2.0 weaknesses listed below. It contains
  **breaking changes**: read "Upgrading from 0.2.0" in the README, which
  compares against the published 0.2.0 only.

  ## Breaking changes
  - **Native Payload sessions.** The custom `sessions` collection, the
    `payload-auth` strategy and the access + refresh cookie pair are gone. A
    session is a Payload session: `payload.secret`, `auth.tokenExpiration`, the
    user's `sessions` array and one `payload-token` cookie. Everyone is signed
    out once. `sessionsCollectionSlug`, `sessionCleanup`,
    `contexts.*.sessionLifetime` and `tokens.defaultSessionLifetime` are
    removed; `tokens.accessTokenLifetime` now defaults to `7200`.
  - **The local strategy is registered** (native sessions need it). Payload's
    email+password login, `forgot-password`, `reset-password` and first-user
    registration are rejected with `403` by default, which is what 0.2.0's
    `disableLocalStrategy: true` did; `passwordLogin: { enabled: true }` opts
    in. An app that sets `auth.disableLocalStrategy` itself now fails at startup
    instead of being overridden. While password login is off, the admin login
    view hides Payload's password form and the forgot-password and
    create-first-user views show a notice instead; create the first user with a
    seed script, a migration or the Local API.
  - **No access rule means no login.** Configure `access.isAllowed`,
    `access.allowedRoles` or `access.allowedDomains`, or opt in to
    `access.allowAllExistingUsers: true`.
  - `magicLink.autoCreateUsers`, `enableOAuth` and `oauth.autoCreateUsers`
    default to `false`; `oauth.linkByEmail` (new) defaults to `false`.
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
    forgot-password and create-first-user views rely on `views.<key>` overrides
    of built-in views, which `@payloadcms/next` ignores before 3.60.0.

  ## Security
  - **Access rules on every path.** `access.isAllowed` / `allowedRoles` /
    `allowedDomains` gate magic link request and verify, passkey login and
    registration, OAuth, Payload's own password login and reset, and **both**
    refresh endpoints. Payload's native `/api/users/refresh-token` — the one the
    admin panel's `autoRefresh` calls — re-checks the rules on every refresh and
    revokes the user's sessions on a denial. Roles, email, application context
    and `access.revokeSessionsOnFields` clear the sessions when they change —
    whoever makes the change, including another admin in the admin panel or a
    Local API call with `overrideAccess: false`.
  - **Foreign credentials can no longer be attached to another account.** The
    `webauthn-credentials` collection denies the generic API; registration binds
    the credential to the session user and requires a recent authentication
    (`webauthn.registrationMaxSessionAgeSeconds`).
  - **Plugin-managed user fields are write-protected.** `socialAccounts`,
    `lastLoginAt`, `lastLoginIp` and a user's own `applicationContext` cannot be
    written over REST, so a user cannot plant a provider identity in their own
    document.
  - **OAuth** uses PKCE and a browser-bound `state`, never creates accounts
    unless `oauth.autoCreateUsers` is set, and attaches a provider identity to
    an existing account by email only with `oauth.linkByEmail` — and only after
    the access rules accepted the login.
  - **Rate limiting actually limits.** Database-backed fixed windows (atomic on
    MongoDB) per address and per IP for magic link, passkey and
    `forgot-password` requests. Requests without a trusted IP share **one**
    constant bucket; the `User-Agent` is never a key. The client IP headers are
    configured (`rateLimit.clientIpHeaders`), never guessed from the
    environment.
  - **Magic links** are single use, stored hashed, bound to the account email
    and re-checked on click. The per-address send budget never extends or
    revives a link. Responses are identical for existing, unknown and disallowed
    addresses.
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
    autofill, German/English through Payload's i18n (merged into the languages
    the app already supports).
  - Sign out everywhere (`/api/auth/logout-all`), `cleanupExpiredAuthRecords()`
    for adapters without TTL indexes, the admin components follow `routes.api`.

  ## Notes
  - Atomic single-use consumption and rate limit counters are verified on
    MongoDB only; other adapters get a startup warning.
  - No new runtime dependencies.

- 63e525f: OAuth: `oauth.allowUser` now also runs for the prospective user
  before an account is created via `oauth.autoCreateUsers`, so a denied login no
  longer leaves an account behind. The PKCE documentation now states precisely
  what protection remains (the `code_verifier` is in the signed, unencrypted
  state).

  Upgrade note (Facebook): Facebook returns no `email_verified` claim, so its
  profiles are treated as unverified. Facebook logins can no longer create
  accounts or link to an existing account by email; only identities already
  stored in `socialAccounts` can sign in. Earlier versions assumed the email was
  verified.

- fb8d9ed: Add Microsoft Entra ID (Microsoft identity platform, OAuth 2.0 +
  OpenID Connect) as an OAuth provider `microsoft`, with a single-tenant
  `tenantId` (multi-tenant aliases are rejected), full ID token validation, a
  stable `tid.oid` identity and a "Sign in with Microsoft" admin login button.
  New per-provider `oauth.providers.<name>.linkByEmail` override of
  `oauth.linkByEmail`; defaults are unchanged. The Microsoft e-mail is trusted
  only with the `xms_edov` optional claim, the global `oauth.linkByEmail` does
  not apply to Microsoft, and a linked identity signs in without an `email`
  claim.

  B2B guest accounts are rejected unless
  `oauth.providers.microsoft.allowGuests: true` (failure code
  `guest_not_allowed`, logged at warn level). A guest is detected, fail closed,
  by the optional ID token claim `acct` (anything but `0`) or by an `idp` claim
  that names another tenant or identity provider than the token's own tenant. A
  token with neither claim cannot be classified: it is accepted and a warning is
  logged once; add the `acct` optional claim for reliable detection. Failed
  logins with `email_missing` / `email_unverified` log which claim names were
  present (never values) and a `reason`, and a linked identity's access rules
  use the stored account e-mail unless the provider verified its address
  (`xms_edov`).

### Patch Changes

- c1d7d18: Fix three admin UI issues: the passkey login button is no longer
  rendered twice when magic links and WebAuthn are both enabled; the "add a
  passkey" prompt now shows a clear "please sign in again" message when the
  session is too old to register a passkey (the `reauth_required` error code is
  preserved by the client); the passkey management field no longer shows the
  signed-in admin's own passkeys on the users create view, and shows an error
  state instead of the empty state when loading passkeys fails.

  The passkey management field now shows a neutral "not permitted" hint (DE +
  EN) when listing a user's passkeys returns HTTP 403, and keeps the red error
  for other failures. The load-failure classification lives in a pure helper
  (`passkeyLoadState`) that is unit-tested without a DOM environment.

- 8f45b4c: Fix ESM loading in Node: relative imports in `dist/` now use explicit
  `.js` extensions, so the package loads outside bundlers.
- eda4d8f: Harden client IP detection and WebAuthn diagnostics.

  - Rate-limit keys now strip the `:port` suffix from IPv4 client addresses, so
    one client cannot get a fresh bucket per source port.
  - Proxy header names are matched case-insensitively.
  - The WebAuthn rpID/origin warnings no longer log once per request. The rpID
    fallback warning is logged once per process (and now names the request
    host). The origin-mismatch warning is logged once per distinct, sanitised
    and truncated origin, capped at 20 origins, so anonymous callers cannot
    flood the logs while a real misconfiguration stays visible. Every occurrence
    is also logged at debug level.

- c603726: The in-memory rate limit fallback (used only while the counter store
  is failing) is now hard-capped at 5000 entries: expired windows go first, then
  the oldest ones, instead of growing with the request rate. The plugin's own
  Local API calls for user lookup and self-registration, rate limit counters and
  WebAuthn challenges now pass `overrideAccess: true` explicitly instead of
  relying on the Local API default. The admin magic-link form shows the
  translated "no connection" message when the request cannot reach the server.
- bdb90b8: Close the first-user registration lockdown for Payload's GraphQL
  `registerFirstUser` mutation while `passwordLogin.enabled` is off; a static
  `email.subject` is now the language-agnostic base that
  `email.messages.<lang>.subject` and `email.translate` can still replace;
  renaming or deleting an unknown passkey id answers `404` instead of `500`.

## 0.2.0

### Minor Changes

- 750b662: Ship admin panel UI components and inject them automatically (new
  `adminUI` option):

  - `AdminMagicLinkLogin` — magic link login form on the admin login view
    (`beforeLogin`), including `?token=` verification and redirect
  - `AdminLoginButtons` — "Sign in with Passkey" plus buttons for configured
    OAuth providers (`afterLogin`)
  - `PasskeyManagementField` — passkey list/register/delete UI field injected
    into the users collection

  Injection respects the feature flags (`enableMagicLink`, `enableWebAuthn`,
  configured OAuth providers) and can be disabled or customised via
  `adminUI: { enabled, context, oauthProviders, passkeyManagementField, redirectPath }`.
  `@payloadcms/ui` is now a peer dependency.

- f140429: Make the post-login redirect generic and configurable:

  - New `onboarding.path` option (static path or `({ context, host }) => string`
    resolver). Users with incomplete profiles are only redirected to
    `<path>?step=onboarding` after OAuth login when this is configured —
    previously the redirect always targeted the context login path, which 404s
    in apps without a frontend onboarding page.
  - Without `onboarding.path`, `returnUrl` is honored.
  - The default `returnUrl` (OAuth initiate, agent login, and unsafe-redirect
    fallbacks) is now the Payload admin route from the consuming config
    (`routes.admin`, usually `/admin`) instead of `/`.

## 0.1.0

### Minor Changes

- 2bf81fb: Initial release: passwordless authentication plugin for Payload
  CMS 3.

  - WebAuthn/passkey registration + authentication (multi-credential, multi-host
    RP resolution with origin allowlist)
  - Magic link email login with rate limiting, anti-enumeration, configurable
    `allowUser` guard and email templates
  - OAuth login for Google and Facebook (verified-email-only, automatic account
    linking)
  - Refresh-token sessions in HttpOnly cookies with device-fingerprint binding,
    request deduplication, and a scheduled cleanup job
  - Optional application contexts with per-context session lifetimes, login
    paths, and email branding
  - Optional onboarding endpoint + fields, last-login tracking, dev-only agent
    auto-login
  - Optional admin login form component
    (`@trieb.work/payload-auth-pwless/client`)

- 6e0a13f: Enforce one-time-use for magic link tokens via JTI tracking. Each
  magic link JWT now includes a `jti` claim; the verify endpoint checks the
  sessions collection for an existing session with that JTI before creating a
  new one, rejecting replay attempts with 401. A unique DB index on
  `magicLinkTokenId` in the sessions collection provides a last line of defence
  against concurrent replays.
