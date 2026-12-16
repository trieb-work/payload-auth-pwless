---
'@trieb.work/payload-auth-pwless': patch
---

The in-memory rate limit fallback (used only while the counter store is failing)
is now hard-capped at 5000 entries: expired windows go first, then the oldest
ones, instead of growing with the request rate. The plugin's own Local API calls
for user lookup and self-registration, rate limit counters and WebAuthn
challenges now pass `overrideAccess: true` explicitly instead of relying on the
Local API default. The admin magic-link form shows the translated "no
connection" message when the request cannot reach the server.
