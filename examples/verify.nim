import std/[result, syncio, times]
import jot
import jot/dom
import sigil

proc main() {.raises.} =
  let key = hmacKey("demo secret: use newHmacKey in production")
  let now = toUnix(getTime())
  let claims = %*{
    "iss": "example-api",
    "sub": "user-1",
    "aud": "example-web",
    "exp": int(now + 900)
  }

  var token = ""
  case sign(claims, key, HS256, SignOptions(kid: "demo-1"))
  of Ok(t):
    token = t
  of Err(e):
    echo "sign failed: ", e.message
    return

  case verify(token, key, HS256, VerifyOptions(
      issuer: "example-api",
      audience: "example-web",
      expectedKid: "demo-1",
      leeway: 30))
  of Ok(c):
    echo "sub: ", c{"sub"}.getStr
    echo "exp: ", getInt(c{"exp"})
  of Err(e):
    echo "verify failed: ", e.message

try: main()
except: echo "unexpected error"
