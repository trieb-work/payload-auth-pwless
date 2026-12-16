---
'@trieb.work/payload-auth-pwless': patch
---

Fix three admin UI issues: the passkey login button is no longer rendered twice
when magic links and WebAuthn are both enabled; the "add a passkey" prompt now
shows a clear "please sign in again" message when the session is too old to
register a passkey (the `reauth_required` error code is preserved by the
client); the passkey management field no longer shows the signed-in admin's own
passkeys on the users create view, and shows an error state instead of the empty
state when loading passkeys fails.

The passkey management field now shows a neutral "not permitted" hint (DE + EN)
when listing a user's passkeys returns HTTP 403, and keeps the red error for
other failures. The load-failure classification lives in a pure helper
(`passkeyLoadState`) that is unit-tested without a DOM environment.
