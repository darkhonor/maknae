#!/usr/bin/env bash
set -euo pipefail
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_COMMON_DIR GIT_ALTERNATE_OBJECT_DIRECTORIES \
  GIT_LITERAL_PATHSPECS GIT_NOGLOB_PATHSPECS GIT_GLOB_PATHSPECS GIT_ICASE_PATHSPECS GIT_GRAFT_FILE
export GIT_NO_REPLACE_OBJECTS=1
# Root override, matching p1-manifest-lint / p2-invert-tree / build-invocation-lint
# / feature-resolution-pin. Added by #219 for one reason: without it this gate
# resolves its own root from the CWD and therefore cannot be pointed at a
# fixture, which is why it was the only gate in this directory with NO
# negative-control probe at all. A floor nobody can probe is not a control.
root="${1:-$(git rev-parse --show-toplevel)}"
f="$root/packaging/isolation-contract.md"
[ -f "$f" ] || { echo "FAIL: $f missing"; exit 1; }
# READABLE, not merely present. `done < "$f"` on an unreadable file made bash
# print its own `Permission denied` and exit 1 with NO `FAIL` line -- a mute
# failure, and unprobeable by `expect_reject`, which requires a printed FAIL.
[ -r "$f" ] || { echo "FAIL: $f is not readable — a file that cannot be read has not been linted"; exit 1; }
fail=0
# Rows actually LINTED, not rows read. The file-exists check above proves the
# document is there; it says nothing about the table inside it still being the
# shape this gate reads. Found by #219's sweep: collapse every row to four
# columns and the `ncols = 5` filter below skips all of them, so the whole
# property x profile enforcement matrix goes unexamined and the gate reports
# `ok` at rc 0. A present file is not a scanned file.
linted=0
# A row belongs to the table whose header precedes it; a non-table line ends the table.
# `\|` is a pipe inside a cell, so it is removed before the row is split.
table=""
while IFS= read -r line; do
  case "$line" in
    \|*) : ;;
    *) table=""; continue ;;
  esac
  line="${line//\\|/}"
  case "$line" in
    "| Property |"*) table=profile; continue ;;
    "| Crate |"*) table=matrix; continue ;;
    \|*---*|\|*:---*) continue ;;
  esac
  ncols=$(echo "$line" | awk -F'|' '{print NF-2}')
  if [ "$table" = matrix ]; then
    [ "$ncols" = "4" ] || { echo "FAIL: a crate × binary matrix row has $ncols columns, not 4: ${line:0:80}"; fail=1; }
    continue
  fi
  [ "$table" = profile ] || continue
  if [ "$ncols" != "5" ]; then
    echo "FAIL: a property × profile row has $ncols columns, not 5 (escape a pipe inside a cell as \\|): ${line:0:80}"
    fail=1
    continue
  fi
  linted=$((linted+1))
  IFS='|' read -r _ _prop c1 c2 c3 c4 _ <<< "$line"
  i=0
  for cell in "$c1" "$c2" "$c3" "$c4"; do
    i=$((i+1))
    echo "$cell" | grep -q "deferred" && continue
    echo "$cell" | grep -q "✓" && continue
    # A blank cell is NOT acceptable — that would silently drop an enforcement requirement.
    if [ -z "$(echo "$cell" | tr -d ' ')" ]; then echo "FAIL: cell $i is EMPTY (must carry a ✓check or 'deferred')"; fail=1; continue; fi
    echo "FAIL: cell $i has neither a ✓check nor 'deferred': ${cell}"; fail=1
  done
done < "$f"
# FLOOR (#219). The loop above runs in THIS shell (`done < "$f"`, not a pipe),
# so the counter survives it.
if [ "$linted" -eq 0 ]; then
  echo "FAIL: linted ZERO rows of the property × profile table in $f."
  echo "  The file is present but the table this gate reads is not: a renamed"
  echo "  header, a reshaped row, or a column added or removed. Nothing was"
  echo "  examined, so 'every cell carries a check or deferred' is not a finding."
  exit 1
fi
rows="$(awk '/^\| Property \|/ {on = 1; next} on && !/^\|/ {on = 0} on' "$f")"
named=0
launch="$root/packaging/launch"
for unit in "$launch"/*.service "$launch"/*.socket; do
  [ -f "$unit" ] || continue
  names="${names:-}${unit##*/} "
done
if [ -f "$launch/packaged-binaries.txt" ]; then
  names="${names:-}$(awk '!/^[[:space:]]*(#|$)/ {printf "%s ", $1}' "$launch/packaged-binaries.txt")"
fi
for name in ${names:-}; do
  if grep -qF -- "\`$name\`" <<<"$rows"; then
    named=$((named+1))
  else
    echo "FAIL: the launch package ships $name, and no property × profile row names it (\`$name\`)"
    fail=1
  fi
done
[ "$fail" -eq 0 ] && echo "isolation-contract-lint: ok ($linted rows linted, $named launch units and binaries named)"
exit "$fail"
