## The JWS algorithms the package speaks.

type
  Alg* = enum
    HS256, HS384, HS512

func algName*(a: Alg): string =
  case a
  of HS256: "HS256"
  of HS384: "HS384"
  of HS512: "HS512"

func hashLen*(a: Alg): int =
  ## The HMAC output length, which is also the minimum key length required by
  ## RFC 7518 section 3.2.
  case a
  of HS256: 32
  of HS384: 48
  of HS512: 64

func parseAlg*(s: string; dest: var Alg): bool =
  ## Exact, case-sensitive lookup. JOSE algorithm names are case-sensitive.
  case s
  of "HS256":
    dest = HS256
    result = true
  of "HS384":
    dest = HS384
    result = true
  of "HS512":
    dest = HS512
    result = true
  else:
    result = false
