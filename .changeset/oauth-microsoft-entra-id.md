---
'@trieb.work/payload-auth-pwless': minor
---

Add Microsoft Entra ID (Microsoft identity platform, OAuth 2.0 + OpenID Connect)
as an OAuth provider `microsoft`, with a single-tenant `tenantId` (multi-tenant
aliases are rejected), full ID token validation, a stable `tid.oid` identity and
a "Sign in with Microsoft" admin login button. New per-provider
`oauth.providers.<name>.linkByEmail` override of `oauth.linkByEmail`; defaults
are unchanged. The Microsoft e-mail is trusted only with the `xms_edov` optional
claim, the global `oauth.linkByEmail` does not apply to Microsoft, and a linked
identity signs in without an `email` claim.

B2B guest accounts are rejected unless
`oauth.providers.microsoft.allowGuests: true` (failure code `guest_not_allowed`,
logged at warn level). A guest is detected, fail closed, by the optional ID
token claim `acct` (anything but `0`) or by an `idp` claim that names another
tenant or identity provider than the token's own tenant. A token with neither
claim cannot be classified: it is accepted and a warning is logged once; add the
`acct` optional claim for reliable detection. Failed logins with `email_missing`
/ `email_unverified` log which claim names were present (never values) and a
`reason`, and a linked identity's access rules use the stored account e-mail
unless the provider verified its address (`xms_edov`).
