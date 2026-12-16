---
'@trieb.work/payload-auth-pwless': patch
---

Close the first-user registration lockdown for Payload's GraphQL
`registerFirstUser` mutation while `passwordLogin.enabled` is off; a static
`email.subject` is now the language-agnostic base that
`email.messages.<lang>.subject` and `email.translate` can still replace;
renaming or deleting an unknown passkey id answers `404` instead of `500`.
