# sigil — agent notes

- `sigil` is a leaf: `std` + `jot` only. Never import `stratus`, `vessel`,
  `siphon` or `breeze` from `src/`. `ci/check_layering.sh` enforces it.
- The algorithm is a caller parameter, never read from the token. Do not add a
  "detect alg from header" path and do not add `none`.
- Verify the signature before parsing or trusting the payload. The header is
  parsed first only because `alg` is needed.
- Base64url is strict: use `encodeUrlSafe`/`decodeUrlSafe` from
  `std/base64`. Do not use `std/base64.decode`, which ignores invalid input.
- JOSE headers and JWT claims are JSON objects. `crit`, `b64` and `zip` are
  rejected until an extension registry exists.
- Duplicate object member names are rejected by `jot`'s parser. Do not add a
  second JSON parser.
- HMAC keys must be at least `hashLen(alg)` bytes. Do not add a
  `allowShortKey` escape hatch to the MVP.
- Signature comparison uses `constantTimeEquals`. Do not use `==` on MACs.
- Errors are `Result` values, not exceptions. `JwtError.detail` must never
  contain token, signature or key material.
- `sign` re-parses its own serialized payload with duplicate rejection before
  signing; a `JsonNode` from a lenient parse must not produce an ambiguous
  token.
- Keep the public umbrella small: `alg`, `errors`, `jwt`, `keys`. Low-level
  `jws`, `header` and `base64url` are opt-in.
- Run `NIMONY=$HOME/Development/projects/nimony-src/bin/nimony ./ci/check.sh`
  after any change.
- Keep `README.md`, `docs/design.md`, `docs/security.md` and
  `docs/roadmap.md` in sync with the API and limits.
