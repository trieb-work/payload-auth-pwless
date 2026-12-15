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
