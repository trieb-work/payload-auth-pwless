---
'@trieb.work/payload-auth-pwless': minor
---

# Generic options, adapter notes and language handling

Follow-up to a genericity audit of this branch: the plugin had grown a few
assumptions about one particular consumer app. Nothing here adds a dependency or
a feature axis — it makes the existing behaviour configurable, documented and
portable.

## Breaking changes at a glance

Also listed in the migration table in the README, which has the full list:

- **No access rule configured → every login is denied** (unless
  `access.allowAllExistingUsers: true`).
- **`serverURL` is required in production** — the plugin throws at startup
  instead of falling back to `http://localhost:3000`.
- **`magicLink.minResponseMs` defaults to `1200`** (was `400`).
- **`magicLink.autoCreateUsers` defaults to `false`**, **`enableOAuth` defaults
  to `false`**.
- **Populated relationship roles are matched by `access.roleDocumentKeys`**
  (default `['slug', 'id']`) instead of an internal list of field names.
- **The plugin no longer adds `de`/`en` to `config.i18n`** — it merges its copy
  into the languages the host app already supports.
- **`@payloadcms/translations` is a peer dependency** (was a dependency).
- **Passwordless logins ignore Payload's password lock** (and clear it) unless
  `accountLockout.blockPasswordlessLogins: true`.
- **Passkey registration requires a session younger than
  `webauthn.registrationMaxSessionAgeSeconds`** (default 10 minutes).

## Access control

- **`access.roleDocumentKeys`** (default `['slug', 'id']`) replaces the internal
  list of plausible role-document field names (`slug`, `name`, `role`, `value`,
  `title`) the resolver used to guess. The document id is still always matchable
  on top of the configured keys, so `allowedRoles` may list a role name, an id,
  or both. Apps whose roles collection stores the name in a field the default
  does not cover set the option (`roleDocumentKeys: ['name']`);
  `access.resolveRoles` stays the fully custom escape hatch.
- `DEFAULT_ROLE_DOCUMENT_KEYS` is exported.

## Emails

- **`email.messages`** replaces single texts per language, and can add a
  language the plugin does not ship (`{ fr: { subject: '…' } }`). Keys are
  BCP-47 tags and are matched case-insensitively; a region-specific entry
  (`'de-AT'`) wins over the language's own entry (`'de'`). Anything not
  overridden keeps the built-in copy, which is German for `de*` and English
  otherwise.
- **`email.translate`** runs for every text after `messages` and receives the
  effective default plus the variables (`productName`, `recipientName`,
  `validityMinutes`, `deviceName`), so an app can interpolate values the
  built-in texts do not expose. Both options also exist per context.
- The built-in English/German copy is unchanged.
- `resolveRequestLanguage` keeps languages the plugin ships no copy for (a `fa`
  request no longer becomes `en` before the templates see it); the texts
  themselves still fall back to English.

## Internationalisation

- **The plugin no longer adds languages to the admin panel.** Previously it
  injected German _and_ English into `config.i18n.supportedLanguages`, which
  added two languages to apps that had configured neither. It now merges its
  copy into the languages the app already supports — German for `de`, English
  for every other language — and passes `supportedLanguages` through untouched.
  An app that configured no i18n keeps Payload's English-only default.
- The app's own strings win **per key** (the merge is deep), so overriding
  `payloadAuthPlugin.magicLink.submit` keeps every other plugin string.

## Packaging

- **`@payloadcms/translations` moved from `dependencies` to `peerDependencies`**
  (`^3.0.0`, the same range as the plugin's `payload` peer). A host app must own
  exactly one copy of it; a plugin that bundles its own risks two copies in the
  tree. The lockfile does not change: pnpm's `autoInstallPeers` already resolves
  the peer at the identical specifier and version (`3.82.1`), which is why
  `pnpm install --frozen-lockfile` still passes.

## Non-MongoDB adapters

- **TTL cleanup and atomic rate-limit counting are MongoDB-only** and are now
  documented as such in the README (features, option reference, security model
  and a dedicated section).
- New **`cleanupExpiredAuthRecords(payload, options?)`** helper deletes expired
  WebAuthn challenges, magic link tokens and rate limit counters through the
  Local API — so it works on Postgres, SQLite and every other adapter — for use
  in a Payload job, cron or scheduled function. Collections that are not
  registered are skipped, and `limit` (default `500`) caps one run.

## Client IP headers

- Vercel auto-detection is documented as **one example topology**, not a
  guarantee: README content that applies to Vercel is labelled
  `Example: Vercel`.
- The startup warning now covers **every** configured header that nothing in the
  current runtime is known to overwrite — including `x-vercel-forwarded-for` on
  a deployment that is not Vercel, and custom headers such as
  `cf-connecting-ip`. Previously only `x-forwarded-for` triggered it.
  `findSpoofableClientIpHeaders` is exported for tests and tooling.

## Documentation

- The README option reference is complete: every option (including every
  rate-limit rule, `webauthn.registrationMaxSessionAgeSeconds`,
  `access.roleDocumentKeys`, the email override and the cleanup helper) has a
  row with its default and meaning.
