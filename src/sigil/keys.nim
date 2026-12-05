## HMAC keys and the HMAC operation.
##
## Key bytes stay private to this module. `computeMac` enforces the RFC 7518
## minimum: the key must be at least as long as the hash output.

import std/[result]
import std/crypto/[hmac, sysrand]
import ./[alg, errors]

type
  HmacKey* = object
    bytes: seq[byte]

func hmacKey*(raw: string): HmacKey =
  ## A key from a secret string. The bytes are copied; the string is not
  ## retained.
  var b = newSeq[byte](raw.len)
  for i in 0 ..< raw.len:
    b[i] = byte(raw[i])
  result = HmacKey(bytes: b)

func hmacKey*(raw: openArray[byte]): HmacKey =
  var b = newSeq[byte](raw.len)
  for i in 0 ..< raw.len:
    b[i] = raw[i]
  result = HmacKey(bytes: b)

func len*(k: HmacKey): int =
  k.bytes.len

proc newHmacKey*(alg: Alg = HS256): Result[HmacKey, JwtError] =
  ## A fresh CSPRNG key for `alg`. The length is exactly the hash output.
  let n = hashLen(alg)
  var b = newSeq[byte](n)
  if not urandom(b):
    return err(jwtError(jeWeakKey, detail = "the system CSPRNG failed"))
  result = ok(HmacKey(bytes: b))

func toSeq(d: openArray[byte]): seq[byte] =
  result = newSeq[byte](d.len)
  for i in 0 ..< d.len:
    result[i] = d[i]

proc computeMac*(k: HmacKey; alg: Alg; data: openArray[byte]):
    Result[seq[byte], JwtError] =
  ## HMAC over `data`. Enforces RFC 7518's minimum key length.
  if k.bytes.len < hashLen(alg):
    return err(jwtError(jeWeakKey,
      detail = "HS256 needs 32 bytes, HS384 48 and HS512 64"))
  case alg
  of HS256:
    result = ok(toSeq(hmacSha256(k.bytes, data)))
  of HS384:
    result = ok(toSeq(hmacSha384(k.bytes, data)))
  of HS512:
    result = ok(toSeq(hmacSha512(k.bytes, data)))
