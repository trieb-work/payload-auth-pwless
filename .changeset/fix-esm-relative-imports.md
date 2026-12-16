---
'@trieb.work/payload-auth-pwless': patch
---

Fix ESM loading in Node: relative imports in `dist/` now use explicit `.js`
extensions, so the package loads outside bundlers.
