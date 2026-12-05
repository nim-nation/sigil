## The JOSE header used by compact JWS.
##
## Only the parameters the package understands are read. Unknown parameters
## are ignored, but `crit`, `b64` and `zip` are rejected: without an
## extension registry, accepting them would claim support we do not have.

import std/[json, result, strutils, unicode]
import jot
import jot/[parse, dom, build]
import ./[alg, errors]

type
  Header* = object
    alg*: Alg
    typ*: string
    kid*: string

proc encodeHeader*(h: Header): string =
  var b = initJsonBuilder()
  objectStart(b)
  field(b, "alg"): put(b, algName(h.alg))
  if h.typ.len > 0:
    field(b, "typ"): put(b, h.typ)
  if h.kid.len > 0:
    field(b, "kid"): put(b, h.kid)
  objectEnd(b)
  result = $finish(b)

proc parseHeader*(text: string; maxDepth = 32): Result[Header, JwtError] =
  if validateUtf8(text) >= 0:
    return err(jwtError(jeMalformed, detail = "header is not UTF-8"))
  var tree = parseJsonLimited(text, maxDepth = maxDepth,
                              rejectDuplicateKeys = true)
  if hasError(tree):
    return err(jwtError(jeMalformed, detail = errorMsg(tree)))
  let root = tree.root
  if kind(root) != JObject:
    return err(jwtError(jeBadHeader, detail = "header is not an object"))

  let algNode = root{"alg"}
  if kind(algNode) != JString:
    return err(jwtError(jeBadHeader, detail = "alg is not a string"))
  var alg = HS256
  if not parseAlg(getStr(algNode), alg):
    return err(jwtError(jeUnsupportedAlg, detail = "unsupported alg"))

  var h = Header(alg: alg, typ: "", kid: "")
  let typNode = root{"typ"}
  if kind(typNode) == JString:
    h.typ = getStr(typNode)
  elif kind(typNode) != JNull:
    return err(jwtError(jeBadHeader, detail = "typ is not a string"))

  let kidNode = root{"kid"}
  if kind(kidNode) == JString:
    h.kid = getStr(kidNode)
  elif kind(kidNode) != JNull:
    return err(jwtError(jeBadHeader, detail = "kid is not a string"))

  if kind(root{"crit"}) != JNull:
    return err(jwtError(jeUnsupportedHeader, detail = "crit is not supported"))
  if kind(root{"b64"}) != JNull:
    return err(jwtError(jeUnsupportedHeader, detail = "b64 is not supported"))
  if kind(root{"zip"}) != JNull:
    return err(jwtError(jeUnsupportedHeader, detail = "zip is not supported"))

  result = ok(h)
