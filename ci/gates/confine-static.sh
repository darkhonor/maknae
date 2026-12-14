#!/usr/bin/env bash
# maknae-confine is the entrypoint of images with no libc of their own (#811), so it must
# load nothing at run time: no native code in its graph, no interpreter, no shared library.
# It ships, so it is built with cargo-auditable and must carry the dependency inventory.
#   confine-static.sh                     build it for the musl target, then check the tree and the binary;
#                                         with CONFINE_OUT set, copy the checked binary there
#   confine-static.sh --elf <file>        check only that ELF file
#   confine-static.sh --tree <file>       check only a `cargo tree --prefix none` listing
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
target="${CONFINE_TARGET:-x86_64-unknown-linux-musl}"
allowed='^(libc|linux-raw-sys|maknae-sys)$'

check_tree() {
  local sys
  sys="$(awk '{print $1}' "$1" | { grep -E -- '-sys$' || true; } | sort -u | { grep -Ev "$allowed" || true; })"
  if [ -n "$sys" ]; then
    echo "FAIL confine-static: maknae-confine's graph has a -sys crate outside libc, linux-raw-sys and maknae-sys: $(echo $sys)"
    return 1
  fi
  if ! grep -q '^maknae-confine ' "$1"; then
    echo "FAIL confine-static: the tree listing does not name maknae-confine"
    return 1
  fi
}

check_elf() {
  local headers dynamic
  [ -f "$1" ] || { echo "FAIL confine-static: no binary at $1"; return 1; }
  headers="$(readelf -lW "$1")" || { echo "FAIL confine-static: readelf cannot read $1"; return 1; }
  dynamic="$(readelf -dW "$1")"
  if grep -q 'INTERP' <<<"$headers"; then
    echo "FAIL confine-static: $1 has a PT_INTERP program header"
    return 1
  fi
  if grep -q '(NEEDED)' <<<"$dynamic"; then
    echo "FAIL confine-static: $1 needs a shared library: $(grep '(NEEDED)' <<<"$dynamic" | tr -s ' ')"
    return 1
  fi
  if ! readelf -SW "$1" | grep -qE '[[:space:]]\.dep-v0[[:space:]]'; then
    echo "FAIL confine-static: $1 has no cargo-auditable dependency inventory (.dep-v0)"
    return 1
  fi
}

case "${1:-}" in
  --elf) check_elf "$2"; echo "confine-static: $2 loads nothing at run time and carries its inventory"; exit 0 ;;
  --tree) check_tree "$2"; echo "confine-static: the tree has no native -sys crate"; exit 0 ;;
  "") ;;
  *) echo "FAIL confine-static: usage: confine-static.sh [--elf <file> | --tree <file>]"; exit 2 ;;
esac

tmp="$(mktemp "${TMPDIR:-/tmp}/maknae-confine-static.XXXXXXXX")"
trap 'rm -f "$tmp"' EXIT
(cd "$root" && cargo tree --locked -p maknae-confine -e normal --target "$target" --prefix none) > "$tmp"
check_tree "$tmp"
(cd "$root" && cargo auditable build --locked --release --target "$target" -p maknae-confine)
out="$(cd "$root" && cargo metadata --format-version 1 --no-deps | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')" \
  || { echo "FAIL confine-static: cargo metadata does not name the target directory"; exit 1; }
check_elf "$out/$target/release/maknae-confine"
[ -z "${CONFINE_OUT:-}" ] || install -m 0755 "$out/$target/release/maknae-confine" "$CONFINE_OUT"
echo "confine-static: maknae-confine for $target links no native code and loads nothing at run time"
