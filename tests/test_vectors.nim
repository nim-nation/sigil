import std/[assertions, base64, json, result, syncio]
import jot/dom
import sigil

proc main() {.raises.} =
  # RFC 7515 Appendix A.1: HS256 with the JWK oct key.
  let token = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  let jwkK = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
  var keyText = ""
  assert decodeUrlSafe(jwkK, keyText)
  let key = hmacKey(keyText)

  let r = verifyAt(token, key, HS256, 1300819379)
  case r
  of Ok(c):
    assert c{"iss"}.getStr == "joe"
    assert getInt(c{"exp"}) == 1300819380
    assert getBool(c{"http://example.com/is_root"})
  of Err(e):
    echo "verify failed: ", e.message, " ", e.detail
    assert false

  echo "RFC 7515 A.1: ok"

try: main()
except: echo "unexpected error"
