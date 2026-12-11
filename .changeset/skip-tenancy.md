---
"@devalexllc/interlock-auth": patch
---

Allow `normalizeClaims(payload, { includeTenancy: false })` to return empty `tenants` and `sites` without reading either claim. Existing calls continue to normalize all claims.
