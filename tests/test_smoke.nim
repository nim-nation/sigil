import std/[result, syncio]
import jot
import jot/dom
import sigil

proc main() {.raises.} =
  let key = hmacKey("01234567890123456789012345678901")
  let now = 1700000000
  let claims = %*{
    "iss": "api",
    "sub": "u1",
    "aud": "web",
    "exp": int(now + 60)
  }
  let signed = sign(claims, key, HS256)
  case signed
  of Ok(token):
    let verified = verifyAt(token, key, HS256, now)
    case verified
    of Ok(c):
      echo c{"sub"}.getStr
    of Err(e):
      echo e.message
  of Err(e):
    echo e.message

try: main()
except: echo "unexpected error"
