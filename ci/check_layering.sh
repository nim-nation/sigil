#!/bin/sh
# sigil is a leaf: std + jot only. It must never reach HTTP, DI or SQL.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
tmp=$(mktemp -d /tmp/sigil-check.XXXXXX)
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/probe.nim" <<'EOF'
import sigil
let k = hmacKey("01234567890123456789012345678901")
discard k.len
EOF

cd "$root"
if ! "$nimony" c -p:"$root/src" -p:"$root/deps/jot/src" --depfile:"$tmp/dep.nif" "$tmp/probe.nim" >/dev/null 2>&1; then
  echo "sigil-layering: FAIL (probe did not compile)"
  exit 1
fi

if grep -Eq 'stratus|vessel|siphon|breeze' "$tmp/dep.nif"; then
  echo "sigil-layering: FAIL (leaf reaches another package)"
  grep -E 'stratus|vessel|siphon|breeze' "$tmp/dep.nif" | head -20
  exit 1
fi

if grep -RInE 'std/(random|md5|sha1)' src >"$tmp/forbidden.out" 2>&1; then
  echo "sigil-layering: FAIL (forbidden crypto/random source)"
  cat "$tmp/forbidden.out"
  exit 1
fi

echo "sigil-layering: ok"
