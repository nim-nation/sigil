# Roadmap and deliberate gaps

## Toolchain dependencies

The MVP depends on two additive stdlib patches, tracked upstream:

- strict URL-safe base64: [issue #3356](https://github.com/nim-lang/nimony/issues/3356),
  [PR #3358](https://github.com/nim-lang/nimony/pull/3358);
- HMAC-SHA-512: [issue #3357](https://github.com/nim-lang/nimony/issues/3357),
  [PR #3359](https://github.com/nim-lang/nimony/pull/3359).

Until they are merged, use the local `nimony-src` checkout.

## Phase 1 — OIDC consumer (urgent)

The next slice is validating tokens from an external OpenID Provider:
RS256/384/512, PS256/384/512, ES256/ES384, JWK and JWKS, and a key set selected
by `kid`. ES512 is not supported because the stdlib has no P-521.

No asymmetric signing is required for this phase. Being an OIDC provider is a
different, larger project: the stdlib has no private-key RSA/ECDSA operations.

The MVP API is shaped for this: `Alg` is an enum that can grow, `jws` is a
separate layer, `kid` and `expectedKid` already exist, and `JwtError` has
`jeUnsupportedAlg` and `jeWeakKey`.

## Phase 2 — `breeze/auth`

Bearer extraction, `before(auth)` middleware, `LocalKey[Principal]`,
`WWW-Authenticate`, and `JwtError` to `Fault` mapping. This is the only place
that knows `sigil`, `stratus` and `vessel` together.

## Phase 3 — OIDC/OAuth2 profiles

ID token validation (`nonce`, `at_hash`, `c_hash`, `auth_time`, `acr`,
`amr`), access token profile RFC 9068, discovery, JWKS fetch/cache with an
origin allowlist, introspection RFC 7662 and revocation RFC 7009.

Note: OAuth2 authorization-code/device flows with opaque provider tokens are
not sigil's job; they live in `oath/oauth` (core) and `breeze/oauth`
(transport/routes). Sigil validates OIDC ID tokens and JOSE profiles only.

## Phase 4 — Logout and sessions

First slice: immediate logout via a `jti` denylist until `exp`, or a per-user
`tokenVersion`. Store in `siphon`/Redis from the HTTP layer.

Initial session option: opaque random refresh/session tokens stored hashed in a
database, rotated on use, with reuse detection. Do not default to JWT refresh
tokens.

Later: password-change invalidation, long sessions and all-device logout.

## Phase 5 — JWE and advanced JOSE

JWE is blocked on AES. AES is a symmetric block cipher; JWE uses AES-GCM or
AES-CBC for content and AES-KW to wrap keys. The stdlib has none of those, so a
standard JWE cannot be implemented without adding AES or calling an audited
library through FFI. Do not invent a ChaCha20-Poly1305 JWE: it is not a
registered JWE algorithm.

Later: JWS JSON serialization, multiple signatures, detached payload,
`b64=false`, `crit` with a registry, JWK thumbprints, DPoP and mTLS-bound
tokens.

## Deliberate gaps

| Gap | Why | Future |
|---|---|---|
| Asymmetric signing | No private-key operations in std | upstream or FFI |
| Ed25519 | Std has X25519 only | upstream or FFI |
| ES512 | No P-521 ECDSA | upstream |
| JWE | No AES | upstream or FFI |
| Revocation | Stateless by design | phase 4 state store |
| Refresh/sessions | Not a JWT concern | opaque tokens in DB |
| Memory zeroization | No portable primitive | upstream |
| Post-quantum | Not available | future |
| Compression | BREACH risk | future, explicit opt-in |
| `jku`/`x5u` fetching | SSRF risk | never automatic |
| Multiple signatures | JWT compact uses one | advanced JWS |
| Fractional NumericDate | strict `JInt` only in the MVP | phase 1 `Compat` profile |
| NumericDate after 2038 on 32-bit | `%*` builds with `int` | int64 JSON support or 64-bit target |
