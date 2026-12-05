## Compact JWS: signing and verification.
##
## The verifier never lets the token choose the algorithm. The caller passes
## the expected `alg`; the header must match it exactly. The signature is
## checked before the payload is parsed or its claims are trusted.

import std/[result, strutils]
import std/crypto/hmac
import ./[alg, base64url, bytes, errors, header, keys]

type
  JwsOptions* = object
    requireTyp*: bool = true
    expectedTyp*: string = "JWT"
    expectedKid*: string
    maxTokenBytes*: int = 64 * 1024
    maxHeaderBytes*: int = 8 * 1024
    maxPayloadBytes*: int = 32 * 1024
    maxJsonDepth*: int = 32

  JwsVerified* = object
    header*: Header
    payload*: string

proc signJws*(payload: string; key: HmacKey; header: Header;
              maxTokenBytes = 64 * 1024): Result[string, JwtError] =
  let headerText = encodeHeader(header)
  let headerSeg = encode(headerText)
  let payloadSeg = encode(payload)
  let signingInput = headerSeg & "." & payloadSeg

  case computeMac(key, header.alg, bytesOf(signingInput))
  of Err(e):
    return err(e)
  of Ok(mac):
    let token = signingInput & "." & encode(mac)
    if token.len > maxTokenBytes:
      return err(jwtError(jeTooLarge, detail = "token exceeds maxTokenBytes"))
    result = ok(token)

proc verifyJws*(token: string; key: HmacKey; alg: Alg;
                opts: JwsOptions = JwsOptions()):
    Result[JwsVerified, JwtError] =
  if token.len > opts.maxTokenBytes:
    return err(jwtError(jeTooLarge, detail = "token exceeds maxTokenBytes"))

  let parts = split(token, '.')
  if parts.len != 3:
    return err(jwtError(jeMalformed, detail = "expected three segments"))
  let headerSeg = parts[0]
  let payloadSeg = parts[1]
  let sigSeg = parts[2]

  if headerSeg.len > opts.maxHeaderBytes:
    return err(jwtError(jeTooLarge, detail = "header exceeds maxHeaderBytes"))
  if payloadSeg.len > opts.maxPayloadBytes:
    return err(jwtError(jeTooLarge, detail = "payload exceeds maxPayloadBytes"))

  var headerText = ""
  case decodeText(headerSeg)
  of Ok(t):
    headerText = t
  of Err(e):
    return err(e)

  var header = Header(alg: HS256, typ: "", kid: "")
  case parseHeader(headerText, opts.maxJsonDepth)
  of Ok(h):
    header = h
  of Err(e):
    return err(e)

  if header.alg != alg:
    return err(jwtError(jeBadAlg, detail = "header alg does not match the expected alg"))

  if opts.requireTyp:
    if header.typ.len == 0:
      return err(jwtError(jeBadHeader, detail = "typ is missing"))
    if cmpIgnoreCase(header.typ, opts.expectedTyp) != 0:
      return err(jwtError(jeBadHeader, detail = "unexpected typ"))
  if opts.expectedKid.len > 0 and header.kid != opts.expectedKid:
    return err(jwtError(jeBadKid, detail = "header kid does not match"))

  var signature: seq[byte] = @[]
  case decodeBytes(sigSeg)
  of Ok(s):
    signature = s
  of Err(e):
    return err(e)

  let signingInput = headerSeg & "." & payloadSeg
  case computeMac(key, alg, bytesOf(signingInput))
  of Err(e):
    return err(e)
  of Ok(mac):
    if not constantTimeEquals(mac, signature):
      return err(jwtError(jeBadSignature, detail = "signature mismatch"))

  var payload = ""
  case decodeText(payloadSeg)
  of Ok(p):
    payload = p
  of Err(e):
    return err(e)

  result = ok(JwsVerified(header: header, payload: payload))
