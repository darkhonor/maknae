#!/usr/bin/env bash
# package_set_check (#809): each package ships exactly its own manifest's binaries and its own
# asset directory's units, and a DEB ships every file of its DEB-only asset directory.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
. "$repo/ci/gates/lib.sh"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/maknae-packaging-sets.XXXXXXXX")"
trap 'rm -rf -- "${scratch:?}"' EXIT INT TERM

pass_n=0; fail_n=0
ok()  { printf 'fixture-ok: %s\n' "$1"; pass_n=$((pass_n+1)); }
bad() { printf 'FIXTURE-FAIL: %s\n' "$1"; fail_n=$((fail_n+1)); }

t="$scratch/t"
tree() {
  rm -rf -- "${t:?}"; mkdir -p "$t/packaging"
  cp -R "$repo/packaging/common" "$repo/packaging/launch" "$repo/packaging/rpm" "$t/packaging/"
}
deb_launch() {
  printf '%s\n' /DEBIAN/control /DEBIAN/postinst /DEBIAN/prerm /DEBIAN/postrm /DEBIAN/conffiles \
    /usr/bin/maknae-launch /usr/lib/systemd/system/maknae-launch@.service \
    /usr/share/polkit-1/rules.d/50-maknae-launch.rules /etc/maknae-launch/launch.yaml \
    /usr/share/maknae-launch/apparmor/usr.bin.passt.local
}
main()   { package_set_check "$1" "$t/packaging/common" "$t/packaging/common/packaged-binaries.txt"; }
launch() { package_set_check "$1" "$t/packaging/launch" "$t/packaging/launch/packaged-binaries.txt" ${2:+"$2"}; }

# $1=label $2=pass|fail $3=text the output must contain, then the command
expect() {
  local l="$1" want="$2" text="$3" rc=0 out; shift 3
  out="$("$@" 2>&1)" || rc=$?
  if [ "$want" = pass ]; then
    [ "$rc" -eq 0 ] && [[ "$out" == *"$text"* ]] && ok "$l" || bad "$l -> rc=$rc out='$out'"
  else
    [ "$rc" -ne 0 ] && [[ "$out" == *"$text"* ]] && ok "$l" || bad "$l -> rc=$rc out='$out'"
  fi
}

tree
spec="$t/packaging/rpm/maknae.spec"
spec_files "$spec" "" >"$scratch/main.list"
spec_files "$spec" maknae-launch >"$scratch/launch.list"
deb_launch >"$scratch/deb.list"
expect "shipped: the main RPM matches packaging/common" pass "set check: maknae ships" main "$scratch/main.list"
expect "shipped: the launch RPM matches packaging/launch" pass "set check: maknae-launch ships" launch "$scratch/launch.list"
expect "shipped: the launch DEB matches packaging/launch and ships deb/" pass "set check: maknae-launch ships" launch "$scratch/deb.list" deb
grep -q 'usr.bin.passt.local' "$scratch/launch.list" \
  && bad "the launch RPM list names the DEB-only usr.bin.passt.local" \
  || expect "DEB-only: usr.bin.passt.local absent from the RPM list passes" pass "set check: maknae-launch ships" launch "$scratch/launch.list"

: >"$t/packaging/launch/maknae-launch-extra.service"
expect "an extra launch unit the subpackage does not ship fails, naming the package" fail "package maknae-launch" launch "$scratch/launch.list"
expect "an extra launch unit fails the DEB too" fail "maknae-launch-extra.service" launch "$scratch/deb.list" deb
tree

awk '{print} $0 == "%files" {print "%{_unitdir}/maknae-launch@.service"}' "$spec" >"$scratch/spec.mainunit"
spec_files "$scratch/spec.mainunit" "" >"$scratch/main.unit.list"
expect "a launch unit in the main %files fails" fail "package maknae:" main "$scratch/main.unit.list"
awk '{print} $0 == "%files" {print "%{_bindir}/maknae-launch"}' "$spec" >"$scratch/spec.mainbin"
spec_files "$scratch/spec.mainbin" "" >"$scratch/main.bin.list"
expect "the launch binary in the main %files fails" fail "package maknae:" main "$scratch/main.bin.list"
grep -v '^%{_bindir}/maknae-launch$' "$spec" >"$scratch/spec.nobin"
spec_files "$scratch/spec.nobin" maknae-launch >"$scratch/launch.nobin.list"
expect "a launch %files without its binary fails" fail "package maknae-launch" launch "$scratch/launch.nobin.list"
grep -v '^%{_unitdir}/maknae-launch@.service$' "$spec" >"$scratch/spec.nounit"
spec_files "$scratch/spec.nounit" maknae-launch >"$scratch/launch.nounit.list"
expect "a launch %files without its unit fails" fail "maknae-launch@.service" launch "$scratch/launch.nounit.list"

grep -v 'usr.bin.passt.local' "$scratch/deb.list" >"$scratch/deb.nopasst.list"
expect "usr.bin.passt.local missing from the DEB staging fails" fail "usr.bin.passt.local" launch "$scratch/deb.nopasst.list" deb
grep -v '^/etc/maknae-launch/launch.yaml$' "$scratch/deb.list" >"$scratch/deb.noyaml.list"
expect "launch.yaml missing from the DEB staging fails" fail "launch.yaml" launch "$scratch/deb.noyaml.list" deb

printf '%s\n' '%{_unknowndir}/x' >>"$scratch/launch.macro.list"; cat "$scratch/launch.list" >>"$scratch/launch.macro.list"
expect "an unexpanded macro fails" fail "unexpanded" launch "$scratch/launch.macro.list"
: >"$scratch/empty.list"
expect "an empty shipped list fails" fail "absent or empty" launch "$scratch/empty.list"
expect "an asset directory no package owns fails" fail "no package owns" \
  package_set_check "$scratch/launch.list" "$t/packaging/rpm" "$t/packaging/launch/packaged-binaries.txt"
expect "a %files section the spec does not have fails" fail "" spec_files "$spec" maknae-nothing

[ "$fail_n" -eq 0 ] || { echo "FAIL: packaging-sets: $fail_n case(s) failed"; exit 1; }
echo "PASS: packaging-sets: $pass_n cases"
