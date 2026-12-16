---
'@trieb.work/payload-auth-pwless': minor
---

OAuth: `oauth.allowUser` now also runs for the prospective user before an
account is created via `oauth.autoCreateUsers`, so a denied login no longer
leaves an account behind. The PKCE documentation now states precisely what
protection remains (the `code_verifier` is in the signed, unencrypted state).

Upgrade note (Facebook): Facebook returns no `email_verified` claim, so its
profiles are treated as unverified. Facebook logins can no longer create
accounts or link to an existing account by email; only identities already stored
in `socialAccounts` can sign in. Earlier versions assumed the email was
verified.
