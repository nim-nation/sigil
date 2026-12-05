## Registered-claim validation (RFC 7519 section 4).
##
## The policy is separate from the token: the caller says which issuer and
## audience it expects, and how much clock skew it tolerates. Type checks run
## even when a policy field is empty, so a malformed claim never slips through.

import std/[json, result]
import jot/dom
import ./errors

type
  ClaimsPolicy* = object
    issuer*: string
    audience*: string
    leeway*: int64
    requireExp*: bool

func badClaim(claim, detail: string): JwtError =
  jwtError(jeBadClaim, claim = claim, detail = detail)

proc validateClaimTypes*(claims: JsonNode): Result[bool, JwtError] =
  if kind(claims) != JObject:
    return err(jwtError(jeBadClaims, detail = "claims are not an object"))

  for name in ["iss", "sub", "jti"]:
    let n = claims{name}
    if kind(n) != JNull and kind(n) != JString:
      return err(badClaim(name, "not a string"))

  let aud = claims{"aud"}
  case kind(aud)
  of JNull:
    discard
  of JString:
    discard
  of JArray:
    for el in items(aud):
      if kind(el) != JString:
        return err(badClaim("aud", "array element is not a string"))
  else:
    return err(badClaim("aud", "not a string or an array of strings"))

  for name in ["exp", "nbf", "iat"]:
    let n = claims{name}
    if kind(n) != JNull and kind(n) != JInt:
      return err(badClaim(name, "not an integer"))

  result = ok(true)

proc audienceMatches(aud: JsonNode; expected: string): bool =
  case kind(aud)
  of JString:
    result = getStr(aud) == expected
  of JArray:
    for el in items(aud):
      if getStr(el) == expected:
        return true
    result = false
  else:
    result = false

proc validateClaims*(claims: JsonNode; now: int64;
                     policy: ClaimsPolicy): Result[bool, JwtError] =
  case validateClaimTypes(claims)
  of Ok(_):
    discard
  of Err(e):
    return err(e)

  let leeway = if policy.leeway > 0: policy.leeway else: 0

  let expNode = claims{"exp"}
  if kind(expNode) == JNull:
    if policy.requireExp:
      return err(jwtError(jeMissingClaim, claim = "exp"))
  else:
    let exp = getInt(expNode)
    if exp <= now - leeway:
      return err(jwtError(jeExpired, claim = "exp"))

  let nbfNode = claims{"nbf"}
  if kind(nbfNode) != JNull:
    let nbf = getInt(nbfNode)
    if nbf > now + leeway:
      return err(jwtError(jeNotYetValid, claim = "nbf"))

  let iatNode = claims{"iat"}
  if kind(iatNode) != JNull:
    let iat = getInt(iatNode)
    if iat > now + leeway:
      return err(jwtError(jeIssuedInFuture, claim = "iat"))

  if policy.issuer.len > 0:
    let iss = claims{"iss"}
    if kind(iss) != JString or getStr(iss) != policy.issuer:
      return err(jwtError(jeBadIssuer, claim = "iss"))

  if policy.audience.len > 0:
    let aud = claims{"aud"}
    if not audienceMatches(aud, policy.audience):
      return err(jwtError(jeBadAudience, claim = "aud"))

  result = ok(true)
