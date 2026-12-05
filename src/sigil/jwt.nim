## JWT on top of compact JWS.
##
## `sign` serialises a claims object and signs it. `verifyAt` verifies the
## JWS, parses the payload only after the signature is good, rejects duplicate
## claim names, and validates the registered claims.

import std/[json, result, times, unicode]
import jot
import jot/[parse, dom]
import ./[alg, claims, errors, header, jws, keys]

type
  SignOptions* = object
    typ*: string = "JWT"
    kid*: string
    maxJsonDepth*: int = 32

  VerifyOptions* = object
    issuer*: string
    audience*: string
    leeway*: int64 = 0
    requireExp*: bool = true
    requireTyp*: bool = true
    expectedTyp*: string = "JWT"
    expectedKid*: string
    maxTokenBytes*: int = 64 * 1024
    maxHeaderBytes*: int = 8 * 1024
    maxPayloadBytes*: int = 32 * 1024
    maxJsonDepth*: int = 32

proc sign*(claims: JsonNode; key: HmacKey; alg: Alg = HS256;
           opts: SignOptions = SignOptions()): Result[string, JwtError] =
  case validateClaimTypes(claims)
  of Ok(_):
    discard
  of Err(e):
    return err(e)
  let header = Header(alg: alg, typ: opts.typ, kid: opts.kid)
  let payload = $claims
  # Do not sign a document that our own verifier would reject: a JsonNode can
  # come from a lenient parse and still carry duplicate member names.
  var checkTree = parseJsonLimited(payload, maxDepth = opts.maxJsonDepth,
                                   rejectDuplicateKeys = true)
  if hasError(checkTree):
    return err(jwtError(jeBadClaims, detail = errorMsg(checkTree)))
  result = signJws(payload, key, header)

proc verifyAt*(token: string; key: HmacKey; alg: Alg; now: int64;
               opts: VerifyOptions = VerifyOptions()):
    Result[JsonNode, JwtError] =
  let jwsOpts = JwsOptions(
    requireTyp: opts.requireTyp,
    expectedTyp: opts.expectedTyp,
    expectedKid: opts.expectedKid,
    maxTokenBytes: opts.maxTokenBytes,
    maxHeaderBytes: opts.maxHeaderBytes,
    maxPayloadBytes: opts.maxPayloadBytes,
    maxJsonDepth: opts.maxJsonDepth)

  var payload = ""
  case verifyJws(token, key, alg, jwsOpts)
  of Err(e):
    return err(e)
  of Ok(verified):
    payload = verified.payload

  if validateUtf8(payload) >= 0:
    return err(jwtError(jeMalformed, detail = "payload is not UTF-8"))

  var tree = parseJsonLimited(payload, maxDepth = opts.maxJsonDepth,
                              rejectDuplicateKeys = true)
  if hasError(tree):
    return err(jwtError(jeMalformed, detail = errorMsg(tree)))
  let root = tree.root

  let policy = ClaimsPolicy(
    issuer: opts.issuer,
    audience: opts.audience,
    leeway: opts.leeway,
    requireExp: opts.requireExp)

  case validateClaims(root, now, policy)
  of Err(e):
    return err(e)
  of Ok(_):
    result = ok(root)

proc verify*(token: string; key: HmacKey; alg: Alg = HS256;
             opts: VerifyOptions = VerifyOptions()):
    Result[JsonNode, JwtError] {.tags: [TimeEffect].} =
  ## Verify against the system clock. Use `verifyAt` in tests.
  result = verifyAt(token, key, alg, toUnix(getTime()), opts)
