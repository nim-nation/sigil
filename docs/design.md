# sigil design

## Layering

```text
errors, alg, bytes          leaves
base64url                   std/base64 strict URL-safe -> Result
keys                        HmacKey, CSPRNG, HMAC length check
header                      JOSE header encode/parse
jws                         compact JWS over HMAC
claims                      registered-claim types and policy
jwt                         claims + JWS orchestration
sigil                       small umbrella
```

`sigil` imports `std` and `jot`. It never imports `stratus`, `vessel`,
`siphon` or `breeze`.

## Token shape

```text
base64url(header) "." base64url(payload) "." base64url(mac)
```

The MAC is computed over the ASCII bytes of
`base64url(header) "." base64url(payload)`, exactly as received.

## Verification order

1. Reject a token over `maxTokenBytes`.
2. Split into exactly three segments.
3. Reject an oversized header or payload segment.
4. Strictly decode the header; validate UTF-8; parse JSON; reject duplicate
   member names; require an object.
5. Require `alg` exactly equal to the caller's `alg`.
6. Apply `typ`, `kid`, `crit`, `b64` and `zip` policy.
7. Strictly decode the signature.
8. Compute the HMAC and compare with `constantTimeEquals`.
9. Only now decode the payload, validate UTF-8, parse JSON, reject duplicates,
   require an object.
10. Validate the registered claims.

Steps 4 and 8 are deliberately separate from step 9: an attacker cannot make
the verifier parse a large or malformed payload before the MAC is checked.

## Base64url

JOSE uses one canonical spelling. `std/base64.decode` is lenient by design, so
the package uses the additive `decodeUrlSafe`:

- URL-safe alphabet only;
- no padding by default;
- no whitespace or standard alphabet;
- length modulo 4 not 1;
- non-zero trailing bits rejected.

`encodeUrlSafe` omits padding by default.

## JSON

`jot`'s `parseJsonLimited` provides the depth limit and, with
`rejectDuplicateKeys = true` (the default), rejects repeated object member
names. The comparison is on the decoded key, so `"a"` and `"\u0061"` collide.
The package never adds a second JSON grammar.

`sign` re-parses its own serialized payload with duplicate rejection before
signing. A `JsonNode` can come from a lenient parse and still carry duplicate
member names; the producer must not emit a token its own verifier rejects.

## HMAC

The stdlib provides HMAC-SHA-256 and HMAC-SHA-384; the local patch adds
HMAC-SHA-512. `hashLen` is both the output length and the RFC 7518 minimum key
length. `computeMac` enforces it before calling the primitive.

`constantTimeEquals` compares the MAC and the received signature. It is not
used for anything secret elsewhere.

## Time

`verifyAt` is pure and takes `now` as a parameter. `verify` reads the
system clock and carries `{.tags: [TimeEffect].}`. Tests use `verifyAt` so
that `exp`, `nbf` and `iat` boundaries are deterministic.

## Errors

Expected failures are `Result[T, JwtError]`. `JwtErrorKind` identifies the
category; `claim` names the responsible claim; `detail` is diagnostics and
must stay free of token material. The public `message` is a short, stable
description and does not include `detail`.
