import std/[assertions, result, syncio]
import sigil/[base64url, errors]

proc main() {.raises.} =
  assert encode("") == ""
  assert encode("f") == "Zg"
  assert encode("fo") == "Zm8"
  assert encode("foo") == "Zm9v"
  assert encode(@[byte 0xfb, 0xff, 0xbf]) == "-_-_"

  case decodeText("Zm9v")
  of Ok(t):
    assert t == "foo"
  of Err(e):
    assert false

  case decodeText("Zg==")
  of Ok(_):
    echo "padded input was accepted"
    assert false
  of Err(e):
    assert e.kind == jeMalformed

  case decodeText("Zm 9v")
  of Ok(_):
    echo "whitespace was accepted"
    assert false
  of Err(e):
    assert e.kind == jeMalformed

  case decodeText("Zh")
  of Ok(_):
    echo "non-zero trailing bits were accepted"
    assert false
  of Err(e):
    assert e.kind == jeMalformed

  case decodeBytes("-_-_")
  of Ok(b):
    assert b.len == 3
    assert b[0] == 0xfb'u8
    assert b[1] == 0xff'u8
    assert b[2] == 0xbf'u8
  of Err(e):
    assert false

  echo "sigil base64url tests: ok"

try: main()
except: echo "unexpected error"
