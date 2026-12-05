# sigil

JWT/JWS compact tokens for Nimony. The MVP speaks HMAC only:
**HS256**, **HS384** and **HS512**.

`sigil` is a leaf package: it knows `std` and `jot`, never HTTP, DI or SQL.
The HTTP adapter belongs to `breeze/auth`; the core stays testable as values.

## Requirements

The package needs a local Nimony checkout with two additive stdlib patches:

- `std/base64`: `encodeUrlSafe` and `decodeUrlSafe` (strict, canonical) —
  [issue #3356](https://github.com/nim-lang/nimony/issues/3356),
  [PR #3358](https://github.com/nim-lang/nimony/pull/3358);
- `std/crypto/hmac`: `HmacSha512` and `hmacSha512` —
  [issue #3357](https://github.com/nim-lang/nimony/issues/3357),
  [PR #3359](https://github.com/nim-lang/nimony/pull/3359).

It also needs the local `jot` with `parseJsonLimited(...,
rejectDuplicateKeys = true)`, which is the default.

Until the stdlib changes are merged upstream, use the local toolchain:

```sh
NIMONY=$HOME/Development/projects/nimony-src/bin/nimony ./ci/check.sh
```

`nimony.paths` lists `src` and `../jot/src`.

## Quick start

```nim
import std/[result, syncio, times]
import jot
import jot/dom
import sigil

proc main() {.raises.} =
  let key = hmacKey("a secret of at least 32 bytes")
  let now = toUnix(getTime())
  let claims = %*{
    "iss": "example-api",
    "sub": "user-1",
    "aud": "example-web",
    "exp": int(now + 900)
  }

  case sign(claims, key, HS256, SignOptions(kid = "k1"))
  of Ok(token):
    case verify(token, key, HS256, VerifyOptions(
        issuer: "example-api", audience: "example-web", leeway: 30))
    of Ok(c):
      echo c{"sub"}.getStr
    of Err(e):
      echo e.message
  of Err(e):
    echo e.message
```

Use `verifyAt(token, key, alg, now, opts)` in tests; `verify` uses the system
clock.

## API

| Symbol | Meaning |
|---|---|
| `Alg` | `HS256`, `HS384`, `HS512` |
| `hmacKey(string)` / `hmacKey(openArray[byte])` | a key from existing material |
| `newHmacKey(alg)` | a CSPRNG key of the hash output length |
| `sign(claims, key, alg, opts)` | `Result[string, JwtError]` |
| `verifyAt(token, key, alg, now, opts)` | `Result[JsonNode, JwtError]` |
| `verify(token, key, alg, opts)` | the same, against the system clock |
| `JwtError`, `message(e)` | typed failure and a short description |

`SignOptions`: `typ` (default `"JWT"`), `kid` and `maxJsonDepth`.
`VerifyOptions`: `issuer`, `audience`, `leeway`, `requireExp`,
`requireTyp`, `expectedTyp`, `expectedKid`, and the size/depth limits.

## Security defaults

- The algorithm is a parameter, never taken from the token.
- `alg: none` is rejected; so are `crit`, `b64` and `zip`.
- Base64url is strict and canonical: no padding, whitespace, standard
  alphabet or non-zero trailing bits.
- Duplicate claim/member names are rejected.
- Header and payload must be JSON objects; payload must be valid UTF-8.
- The signature is checked before the payload is parsed.
- HMAC keys must be at least the hash output: 32, 48 or 64 bytes.
- Signature comparison is constant-time.
- Errors never contain the token, the signature or the key.

## What this is not

- No encryption: the payload is readable. Use TLS.
- No JWK/JWKS, RSA, ECDSA or EdDSA yet.
- No JWE: the stdlib has no AES.
- No refresh tokens, sessions or revocation.
- No HTTP middleware.

See [docs/roadmap.md](docs/roadmap.md) and
[docs/security.md](docs/security.md).

## Tests

```sh
NIMONY=$HOME/Development/projects/nimony-src/bin/nimony ./ci/check.sh
```

The suite covers RFC 7515 Appendix A.1, HS256/384/512 round-trips, RFC 4231,
strict base64url, time claims, issuer/audience, duplicate claims, unsupported
headers, weak keys and size limits.

## Documentation

- [Design](docs/design.md): layers, validation order, invariants.
- [Security](docs/security.md): threat model and production checklist.
- [Roadmap](docs/roadmap.md): OIDC, HTTP, logout, sessions, JWE.
