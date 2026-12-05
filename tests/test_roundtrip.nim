import std/[assertions, json, result, syncio]
import jot
import jot/[dom, parse]
import sigil
import sigil/[base64url, header, jws]

proc signToken(claims: JsonNode; key: HmacKey; alg: Alg;
               opts = SignOptions()): string {.raises.} =
  case sign(claims, key, alg, opts)
  of Ok(t):
    result = t
  of Err(e):
    echo "sign failed: ", e.message, " ", e.detail
    assert false

proc verifyToken(token: string; key: HmacKey; alg: Alg; now: int64;
                 opts = VerifyOptions()): JsonNode {.raises.} =
  case verifyAt(token, key, alg, now, opts)
  of Ok(c):
    result = c
  of Err(e):
    echo "verify failed: ", e.message, " ", e.detail
    assert false

proc rawToken(payload: string; key: HmacKey): string {.raises.} =
  case signJws(payload, key, Header(alg: HS256, typ: "JWT", kid: ""))
  of Ok(t):
    result = t
  of Err(e):
    echo "raw sign failed: ", e.message
    assert false

proc expectError(token: string; key: HmacKey; alg: Alg; now: int64;
                 opts: VerifyOptions; kind: JwtErrorKind) {.raises.} =
  case verifyAt(token, key, alg, now, opts)
  of Ok(_):
    echo "expected an error, got success"
    assert false
  of Err(e):
    if e.kind != kind:
      echo "wrong error: ", e.message, " ", e.detail
      assert false

proc main() {.raises.} =
  let now = 1700000000
  let key = hmacKey("0123456789012345678901234567890101234567890123456789012345678901")

  for alg in [HS256, HS384, HS512]:
    let token = signToken(%*{
      "iss": "api",
      "sub": "u1",
      "aud": "web",
      "exp": int(now + 60)
    }, key, alg)
    let c = verifyToken(token, key, alg, now,
      VerifyOptions(issuer: "api", audience: "web"))
    assert c{"sub"}.getStr == "u1"

  # aud may be an array; leeway extends exp and nbf.
  let arrayAud = signToken(%*{
    "aud": ["web", "api"],
    "exp": int(now - 1)
  }, key, HS256)
  discard verifyToken(arrayAud, key, HS256, now,
    VerifyOptions(audience: "web", leeway: 10))

  # kid is checked exactly when requested.
  let withKid = signToken(%*{"exp": int(now + 60)}, key, HS256,
    SignOptions(kid: "k1"))
  discard verifyToken(withKid, key, HS256, now,
    VerifyOptions(expectedKid: "k1"))
  expectError(withKid, key, HS256, now,
    VerifyOptions(expectedKid: "k2"), jeBadKid)

  # Wrong algorithm and wrong signature.
  expectError(withKid, key, HS384, now, VerifyOptions(), jeBadAlg)
  var tampered = withKid
  tampered[tampered.len - 1] = if tampered[tampered.len - 1] == 'A': 'B' else: 'A'
  expectError(tampered, key, HS256, now, VerifyOptions(), jeBadSignature)

  # Time claims.
  let expired = signToken(%*{"exp": int(now - 1)}, key, HS256)
  expectError(expired, key, HS256, now, VerifyOptions(), jeExpired)
  let notYet = signToken(%*{"exp": int(now + 60), "nbf": int(now + 10)},
    key, HS256)
  expectError(notYet, key, HS256, now, VerifyOptions(), jeNotYetValid)
  let futureIat = signToken(%*{"exp": int(now + 60), "iat": int(now + 10)},
    key, HS256)
  expectError(futureIat, key, HS256, now, VerifyOptions(), jeIssuedInFuture)
  let noExp = signToken(%*{"sub": "u1"}, key, HS256)
  expectError(noExp, key, HS256, now, VerifyOptions(), jeMissingClaim)
  discard verifyToken(noExp, key, HS256, now, VerifyOptions(requireExp: false))

  # Issuer and audience.
  let issToken = signToken(%*{"iss": "api", "exp": int(now + 60)}, key, HS256)
  expectError(issToken, key, HS256, now, VerifyOptions(issuer: "other"),
    jeBadIssuer)
  let audToken = signToken(%*{"aud": "web", "exp": int(now + 60)}, key, HS256)
  expectError(audToken, key, HS256, now, VerifyOptions(audience: "other"),
    jeBadAudience)

  # Claim types are checked even when the corresponding policy is empty.
  let badExp = rawToken("""{"exp":"soon"}""", key)
  expectError(badExp, key, HS256, now, VerifyOptions(requireExp: false),
    jeBadClaim)
  let badAud = rawToken("""{"aud":7,"exp":2000000000}""", key)
  expectError(badAud, key, HS256, now, VerifyOptions(), jeBadClaim)

  # A JsonNode that came from a lenient parse can still carry duplicates;
  # sign must refuse to produce a token its own verifier rejects.
  var lenient = parseJsonLimited("""{"exp":1,"exp":2}""",
                                 rejectDuplicateKeys = false)
  case sign(lenient.root, key, HS256)
  of Ok(_):
    echo "duplicate claims were signed"
    assert false
  of Err(e):
    assert e.kind == jeBadClaims

  # Duplicate claim names are rejected by the JWT layer.
  let dupPayload = "{\"exp\":1,\"exp\":2}"
  let header = Header(alg: HS256, typ: "JWT", kid: "")
  case signJws(dupPayload, key, header)
  of Ok(t):
    expectError(t, key, HS256, now, VerifyOptions(requireExp: false),
      jeMalformed)
  of Err(e):
    echo "raw sign failed: ", e.message
    assert false

  # Unsupported and unknown headers.
  case parseHeader("{\"alg\":\"none\",\"typ\":\"JWT\"}")
  of Ok(_):
    echo "none was accepted"
    assert false
  of Err(e):
    assert e.kind == jeUnsupportedAlg
  case parseHeader("{\"alg\":\"HS256\",\"typ\":\"JWT\",\"crit\":[\"exp\"]}")
  of Ok(_):
    echo "crit was accepted"
    assert false
  of Err(e):
    assert e.kind == jeUnsupportedHeader
  case parseHeader("{\"alg\":\"HS256\",\"typ\":\"JWT\",\"b64\":false}")
  of Ok(_):
    echo "b64 was accepted"
    assert false
  of Err(e):
    assert e.kind == jeUnsupportedHeader

  # typ is required by default and can be relaxed explicitly.
  case signJws("{\"exp\":2000000000}", key,
      Header(alg: HS256, typ: "", kid: ""))
  of Ok(t):
    expectError(t, key, HS256, now, VerifyOptions(), jeBadHeader)
    discard verifyToken(t, key, HS256, now, VerifyOptions(requireTyp: false))
  of Err(e):
    echo "header sign failed: ", e.message
    assert false

  # Padded base64url is not canonical.
  let padded = base64url.encode("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") &
    "=" & "." & base64url.encode("{}") & ".AAAA"
  expectError(padded, key, HS256, now, VerifyOptions(), jeMalformed)

  # Weak keys are rejected.
  let weak = hmacKey("too short")
  case sign(%*{"exp": int(now + 60)}, weak, HS256)
  of Ok(_):
    echo "weak key was accepted"
    assert false
  of Err(e):
    assert e.kind == jeWeakKey

  # Token size limit.
  expectError(withKid, key, HS256, now,
    VerifyOptions(maxTokenBytes: 8), jeTooLarge)

  echo "sigil round-trip and negative tests: ok"

try: main()
except: echo "unexpected error"
