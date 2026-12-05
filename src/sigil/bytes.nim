## Small string/byte conversions shared by the JOSE layers.

func bytesOf*(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = byte(s[i])

func stringOf*(b: openArray[byte]): string =
  result = newStringOfCap(b.len)
  for x in b:
    result.add char(x)
