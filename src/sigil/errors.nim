## Typed JWT errors.
##
## Expected failures travel as values: the public API returns
## `Result[T, JwtError]`. The `detail` string is for the application log; it
## never contains the token, the signature or the key.

type
  JwtErrorKind* = enum
    jeMalformed, jeTooLarge, jeUnsupportedAlg, jeBadAlg, jeBadSignature,
    jeWeakKey, jeBadHeader, jeUnsupportedHeader, jeBadClaims, jeMissingClaim,
    jeBadClaim, jeExpired, jeNotYetValid, jeIssuedInFuture, jeBadIssuer,
    jeBadAudience, jeBadKid

  JwtError* = object
    kind*: JwtErrorKind
    claim*: string   ## the claim involved, when one is responsible
    detail*: string  ## safe, human-readable context; never token material

func jwtError*(kind: JwtErrorKind; claim = ""; detail = ""): JwtError =
  JwtError(kind: kind, claim: claim, detail: detail)

func message*(e: JwtError): string =
  ## A short, stable description. `detail` is deliberately not included:
  ## it belongs to diagnostics, not to a response body.
  case e.kind
  of jeMalformed: "malformed token"
  of jeTooLarge: "token too large"
  of jeUnsupportedAlg: "unsupported algorithm"
  of jeBadAlg: "algorithm mismatch"
  of jeBadSignature: "signature mismatch"
  of jeWeakKey: "HMAC key is shorter than the hash output"
  of jeBadHeader: "invalid JOSE header"
  of jeUnsupportedHeader: "unsupported JOSE header extension"
  of jeBadClaims: "invalid claims set"
  of jeMissingClaim: "required claim is missing"
  of jeBadClaim: "invalid claim"
  of jeExpired: "token expired"
  of jeNotYetValid: "token not yet valid"
  of jeIssuedInFuture: "token issued in the future"
  of jeBadIssuer: "issuer mismatch"
  of jeBadAudience: "audience mismatch"
  of jeBadKid: "key id mismatch"
