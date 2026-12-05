## Strict, canonical base64url for JOSE.
##
## The standard library's `decode` is deliberately lenient. JOSE needs one
## exact spelling: no padding by default, no whitespace, no standard alphabet
## and no non-zero trailing bits. `encodeUrlSafe`/`decodeUrlSafe` in
## `std/base64` provide that pair.

import std/[base64, result]
import ./[bytes, errors]

func encode*(data: openArray[byte]): string =
  encodeUrlSafe(data)

func encode*(s: string): string =
  encodeUrlSafe(s)

proc decodeText*(s: string): Result[string, JwtError] =
  var text = ""
  if decodeUrlSafe(s, text):
    result = ok(text)
  else:
    result = err(jwtError(jeMalformed, detail = "invalid base64url"))

proc decodeBytes*(s: string): Result[seq[byte], JwtError] =
  var text = ""
  if decodeUrlSafe(s, text):
    result = ok(bytesOf(text))
  else:
    result = err(jwtError(jeMalformed, detail = "invalid base64url"))
