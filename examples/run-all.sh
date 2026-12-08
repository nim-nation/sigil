#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
cd "$root"
for t in examples/*.nim; do
  echo "== $t"
  "$nimony" c -r -p:src -p:deps/jot/src "$t"
done
