# sigil security

## Threat model

A JWT is a signed, readable claims document. `sigil` protects integrity and
the registered-claim checks. It does not provide confidentiality, revocation,
session storage or client-side token protection.

## Defaults

- `alg` is a caller parameter; the token cannot select it.
- `none`, `crit`, `b64` and `zip` are rejected.
- Base64url is strict and canonical.
- Duplicate member names are rejected.
- HMAC keys must be at least the hash output (32/48/64 bytes).
- `exp` is required by default.
- `typ` is required by default and defaults to `"JWT"`.
- The signature is checked before the payload is parsed.
- MACs are compared in constant time.
- Errors never contain tokens, signatures or keys.

## Key handling

- Use `newHmacKey(alg)` for a random key.
- A password is not a key. If a human secret is unavoidable, derive a key with
  a proper KDF; `sigil` does not ship one.
- Keep keys out of source control and logs.
- Rotate keys: sign with the new key, keep the old key for verification until
  the maximum token lifetime has passed. The MVP has one key and an optional
  `kid` check; a key set is phase 1.
- HMAC secrets must never be shipped to a public client.

## Validation policy

Set `issuer` and `audience` in production. An empty policy field means "do not
check that claim", which is useful for generic tools and dangerous for an API.
Use a small `leeway` (30–60 seconds) to tolerate clock skew, not to extend
sessions.

## Transport and client storage

- TLS is mandatory.
- Prefer short access tokens (5–15 minutes).
- For browsers, prefer `HttpOnly`, `Secure`, `SameSite` cookies over
  `localStorage`. If cookies carry auth, add CSRF protection.
- Never log a token or put one in a URL.

## Logout and revocation

A stateless JWT remains valid until `exp`. If immediate logout is required, add
server-side state:

- a `jti` denylist until `exp`, or
- a per-user `tokenVersion`/`notBefore` checked on each request.

That state belongs to `breeze/auth` or the application, not to `sigil`.
Refresh tokens should be opaque random values stored hashed in a database,
rotated on use, with reuse detection. They should not be JWTs by default.

## What is not covered

- No AES/JWE, so no encrypted claims.
- No asymmetric signing; OIDC verification is a later phase.
- No secure memory zeroization; keys live in process memory.
- No protection against a compromised server or key.
- No replay protection; `jti` is only validated as a string.
- No protection against XSS/CSRF beyond transport guidance.
- No post-quantum algorithms.
