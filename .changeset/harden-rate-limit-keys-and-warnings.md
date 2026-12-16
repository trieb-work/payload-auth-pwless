---
'@trieb.work/payload-auth-pwless': patch
---

Harden client IP detection and WebAuthn diagnostics.

- Rate-limit keys now strip the `:port` suffix from IPv4 client addresses, so
  one client cannot get a fresh bucket per source port.
- Proxy header names are matched case-insensitively.
- The WebAuthn rpID/origin warnings no longer log once per request. The rpID
  fallback warning is logged once per process (and now names the request host).
  The origin-mismatch warning is logged once per distinct, sanitised and
  truncated origin, capped at 20 origins, so anonymous callers cannot flood the
  logs while a real misconfiguration stays visible. Every occurrence is also
  logged at debug level.
