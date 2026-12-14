---
'@trieb.work/payload-auth-pwless': minor
---

# Access rules, rpID precedence and passwordless hardening

Follow-up to the independent security review of the 0.3.0 branch. **Breaking
changes** are marked; see the migration table in the README.

## Access control

- **New `access.isAllowed`** — a pluggable, asynchronous access rule
  (`({ user, req, method, payload, email }) => boolean`) enforced on **every**
  session-issuing path: magic link request **and** verify, passkey login,
  passkey registration, OAuth, Payload's own email+password login, password
  reset and token refresh. `method` tells the rule which door is being used.
- **Relationship roles now work.** `allowedRoles` understands plain strings,
  `hasMany` selects, relationship ids and populated relationship documents
  (matched by `slug`, `name`, `role`, `value`, `title` **and** id via
  `access.roleFields`), and a custom `access.resolveRoles` resolver covers
  relationships that are not populated. Users are re-read with `depth: 1` before
  the rules run — including in the `beforeLogin` hook, which previously saw raw
  ids and locked **every** relationship-role admin out.
- **Secure default: no rule means no login.** Without
  `access.isAllowed`/`allowedRoles`/`allowedDomains` every login is denied and
  the plugin logs a loud startup error. `access.allowAllExistingUsers: true`
  restores the old "any existing user" behaviour explicitly.
- **Sessions follow the role.** `/api/auth/refresh` re-checks the rules and
  revokes the user's sessions when they no longer pass, and a new `afterChange`
  hook clears `sessions` when roles, email or application context change (so
  Payload's own `/api/users/refresh-token` cannot keep a revoked session alive).

## WebAuthn

- **The configured `rpID` now wins over the request hostname.** Ceremonies are
  only served for an origin whose host is the rpID or a subdomain of it, so
  `rpID: 'example.com'` serves both the apex and `www.` and migrated passkeys
  keep working. Apex/subdomain origin lists are supported, every allowed origin
  is validated against the rpID on `onInit`, and the request-host fallback
  happens only when no rpID is configured — with a warning in production.
- **Passkey login re-reads the account** from the users collection before the
  rules run: the credential's populated `user` field only reaches one level
  deep, so a relationship role would otherwise arrive as a raw id and deny a
  legitimate login.
- **Passkey registration is a step-up operation.** Adding a credential (which
  outlives the session, the logout and the password) requires a session younger
  than `webauthn.registrationMaxSessionAgeSeconds` (default 10 minutes, `0`
  disables). Older sessions get `401 { code: 'reauth_required' }` from both
  `register-options` and `register-verify`.

## Other findings

- **Fail closed without `serverURL`.** In production the plugin throws instead
  of silently falling back to `http://localhost:3000` (which produced insecure
  cookies, localhost magic links and a localhost rpID).
- **Password lockout no longer blocks passwordless logins.** A passkey, magic
  link or OAuth login succeeds on an account Payload locked after failed
  password attempts, and clears the lock.
- **Timing floor** raised to `magicLink.minResponseMs: 1200` by default.
- **Client IP headers** are environment-aware: `['x-vercel-forwarded-for']` when
  `VERCEL` is set, otherwise `['x-forwarded-for']` (right-most entry); a startup
  warning explains when to configure them explicitly.
- **Targeted per-address DoS:** the per-address magic link budget counts only
  requests that would send a link, never answers `429` (that would be an
  existence oracle), and refreshes the stored expiry of the last link that was
  actually delivered so the victim stays able to log in.
- **Magic link verify** requires the account's current email to equal the email
  on the token and re-runs `magicLink.allowUser` plus the access rules.
- **OAuth** only auto-creates accounts from a **verified** provider email, and
  runs the access rules _before_ creating the account.
- **`agentLogin.userData`** lets the dev-only agent account carry the role your
  access rule requires.

## Housekeeping

- `access.roleField` is deprecated in favour of `access.roleFields`.
- `allowedOrigins` entries are canonicalized (trailing slashes, default ports).
- `isSafeRedirectPath` rejects control characters (`/\t/evil.com` is parsed as
  `//evil.com` once a browser strips the tab).
- New exports: `hasAccessRule`, `resolveUserRoles`, `checkSessionFreshness`,
  `sessionAgeSeconds`, `magicLinkTokenLifetime`, `isHostWithinRpID`,
  `findRpIDOriginMismatches`, `resolveDefaultClientIpHeaders`,
  `DEFAULT_MAGIC_LINK_MIN_RESPONSE_MS`,
  `MAGIC_LINK_TOKEN_MAX_LIFETIME_MULTIPLIER`,
  `DEFAULT_REGISTRATION_SESSION_MAX_AGE_SECONDS`, `DEFAULT_ROLE_FIELDS`,
  `normalizeOrigin(s)` and the `AccessCheckArgs`/`AccessMethod`/`RoleResolver`/
  `AccountLockoutConfig` types.
- No new dependencies.
