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

  case sign(claims, key, HS256, SignOptions(kid: "demo-1"))
  of Ok(token):
    echo token
  of Err(e):
    echo "sign failed: ", e.message

try: main()
except: echo "unexpected error"
