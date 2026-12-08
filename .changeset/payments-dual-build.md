---
"@certifieddata/payments": patch
---

Ship a real CommonJS build: `require("@certifieddata/payments")` now works (main and the require export pointed at a dist/index.cjs that was never built). Adds a README and limits the tarball to dist.
