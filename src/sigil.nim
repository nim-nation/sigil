## sigil — JWT/JWS compact tokens for Nimony.
##
## The MVP speaks HMAC only (HS256/384/512). It is a leaf: it knows
## `std` and `jot`, never HTTP, DI or SQL.
##
## ```nim
## import std/[result, times]
## import jot
## import jot/dom
## import sigil
##
## let key = hmacKey("a secret of at least 32 bytes")
## let issued = sign(%*{"sub": "u1", "exp": int(toUnix(getTime()) + 900)}, key)
## ```

import sigil/[alg, errors, jwt, keys]
export alg
export errors
export jwt
export keys
