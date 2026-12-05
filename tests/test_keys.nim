import std/[assertions, json, result, syncio, times]
import jot
import jot/dom
import sigil

proc main() {.raises.} =
  assert algName(HS256) == "HS256"
  assert algName(HS384) == "HS384"
  assert algName(HS512) == "HS512"
  var parsed = HS256
  assert parseAlg("HS384", parsed)
  assert parsed == HS384
  assert not parseAlg("hs256", parsed)

  assert hashLen(HS256) == 32
  assert hashLen(HS384) == 48
  assert hashLen(HS512) == 64

  let data = @[byte 1, 2, 3, 4]
  var macs: seq[seq[byte]] = @[]
  for alg in [HS256, HS384, HS512]:
    case newHmacKey(alg)
    of Ok(k):
      assert k.len == hashLen(alg)
      case computeMac(k, alg, data)
      of Ok(m):
        assert m.len == hashLen(alg)
        macs.add m
      of Err(e):
        echo "mac failed: ", e.message
        assert false
    of Err(e):
      echo "key failed: ", e.message
      assert false

  # Two independent keys produce different MACs.
  assert macs[0] != macs[1]
  assert macs[0] != macs[2]

  let weak = hmacKey("short")
  case computeMac(weak, HS256, data)
  of Ok(_):
    echo "weak key was accepted"
    assert false
  of Err(e):
    assert e.kind == jeWeakKey

  # The convenience verifier uses the system clock.
  let key = hmacKey("01234567890123456789012345678901")
  let now = toUnix(getTime())
  case sign(%*{"exp": int(now + 60)}, key)
  of Ok(token):
    case verify(token, key)
    of Ok(c):
      assert getInt(c{"exp"}) > now
    of Err(e):
      echo "verify failed: ", e.message
      assert false
  of Err(e):
    echo "sign failed: ", e.message
    assert false

  echo "sigil key and clock tests: ok"

try: main()
except: echo "unexpected error"
