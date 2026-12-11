# @devalexllc/interlock-auth

## 0.3.1

### Patch Changes

- ccb09c7: Allow `normalizeClaims(payload, { includeTenancy: false })` to return empty `tenants` and `sites` without reading either claim. Existing calls continue to normalize all claims.

## 0.3.0

### Minor Changes

- 87ea842: Add the `./claims` entry with the real `normalizeClaims()`, which the root entry re-exports. Every list comes back without repeats, `sites` comes from the token, and a malformed `sites` claim throws `MalformedClaimError`.

  Breaking changes:

  - `roles` keeps realm roles bare but now returns client roles as `<client>:<role>` instead of bare, and drops any role whose name holds `:`. A caller matching a bare client role must match the prefixed form.
  - `better-auth` and `kysely` are now optional peers, so npm no longer installs them because of this package. A host of the root entry must declare both itself, and a host of `./react` must declare `better-auth`, at the versions in `peerDependencies`. Better Auth brings a copy of Kysely of its own; declaring `kysely` is what pins it to a supported version. A backend that uses only `./claims` needs neither.
  - `normalizeClaims()` now throws `MalformedClaimError` for a present `sites` claim that is not a non-empty array of non-empty strings. A value with leading or trailing whitespace, or with any character of Unicode's "Other" category (controls, format characters, surrogates, private-use and unassigned code points) or a line or paragraph separator, other than the zero-width joiner, non-joiner, and soft hyphen, or not in Unicode NFC form, is refused too. A caller catches it, recognizing it with `isMalformedClaimError()`, and refuses the request with 403; left uncaught it becomes a 500.
  - `normalizeClaims()` throws `MalformedClaimError` with `claim` `"payload"` for an argument that is not an object, is a list, is a promise, or is a whole `jwtVerify` result, where it used to return empty lists or throw a `TypeError`.

## 0.2.0

### Minor Changes

- 324e1de: Carry Keycloak’s preferred_username as user.username and refresh mapped fields on login.
- 64376d4: Add the React session provider, contract-aware fetch and notification socket, catalog client, and Compose demo.

## 0.1.0

### Minor Changes

- 895c81f: Extract the package core from Interlock into the root entry: `createKeycloakAuthOptions`, the session-grant store, hooks and refresher, the exposure allow-list, the back-channel receiver and RP-initiated logout, the cookie-name policy, and a `normalizeClaims` stub.

## 0.0.1

### Patch Changes

- 2ea5dcd: Initial scaffold: the `.`, `./next`, and `./react` entry points exist and are empty.
