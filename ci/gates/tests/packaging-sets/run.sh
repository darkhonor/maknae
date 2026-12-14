#!/usr/bin/env bash
# package_set_check (#809): each package ships exactly its own manifest's binaries and its own
# asset directory's units, and a DEB ships every file of its DEB-only asset directory.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
. "$repo/ci/gates/lib.sh"
. "$repo/ci/gates/packaged-binaries.sh"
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
d="$scratch/deb"
deb_stage() { # the launch DEB payload as build-deb.sh stages it, in $d
  local l="$t/packaging/launch"
  rm -rf -- "${d:?}"; mkdir -p "$d/DEBIAN" "$d/usr/bin" "$d/usr/lib/systemd/system/user@.service.d" "$d/usr/lib/systemd/user" "$d/etc/maknae-launch/keys"
  sed -e 's/^Version:.*/Version: 9.9.9-1/' -e 's/maknae (= [^)]*)/maknae (= 9.9.9-1)/' "$l/deb/control" >"$d/DEBIAN/control"
  cp "$l/deb/postinst" "$l/deb/prerm" "$l/deb/postrm" "$d/DEBIAN/"
  echo /etc/maknae-launch/launch.yaml >"$d/DEBIAN/conffiles"
  : >"$d/usr/bin/maknae-launch"
  mkdir -p "$d/usr/libexec/maknae"; : >"$d/usr/libexec/maknae/maknae-confine"
  cp "$l/maknae-launch@.service" "$d/usr/lib/systemd/system/"
  mkdir -p "$d/usr/lib/systemd/system/maknae-launch@.service.d"
  cp "$l/deb/maknae-launch-runtime.conf" "$d/usr/lib/systemd/system/maknae-launch@.service.d/"
  cp "$l/deb/maknae-launch-runtime@.service" "$d/usr/lib/systemd/system/"
  cp "$l/user/maknae-launch.service" "$d/usr/lib/systemd/user/"
  cp "$l/user-delegate.conf" "$d/usr/lib/systemd/system/user@.service.d/50-maknae-launch.conf"
  cp "$l/deb/launch.yaml" "$d/etc/maknae-launch/launch.yaml"
}
deb_list() { (cd "$d" && find . \( -type f -o -type l \) | sed 's|^\.||') >"$1"; }
main()   { package_set_check "$1" "$t/packaging/common" "$t/packaging/common/packaged-binaries.txt"; }
launch() { package_set_check "$1" "$t/packaging/launch" "$t/packaging/launch/packaged-binaries.txt" ${2:+"$2" "$d"}; }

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
deb_stage; deb_list "$scratch/deb.list"
expect "shipped: the main RPM matches packaging/common" pass "set check: maknae ships" main "$scratch/main.list"
expect "shipped: the launch RPM matches packaging/launch" pass "set check: maknae-launch ships" launch "$scratch/launch.list"
expect "shipped: the launch DEB matches packaging/launch and ships deb/" pass "set check: maknae-launch ships" launch "$scratch/deb.list" deb
expect "DEB-only: the RPM check does not ask for deb/launch.yaml's variant" pass "set check: maknae-launch ships" launch "$scratch/launch.list"

: >"$t/packaging/launch/maknae-launch-extra.service"
expect "an extra launch unit the subpackage does not ship fails, naming the package" fail "package maknae-launch" launch "$scratch/launch.list"
expect "an extra launch unit fails the DEB too" fail "maknae-launch-extra.service" launch "$scratch/deb.list" deb
tree; deb_stage

awk '{print} $0 == "%files" {print "%{_unitdir}/maknae-launch@.service"}' "$spec" >"$scratch/spec.mainunit"
spec_files "$scratch/spec.mainunit" "" >"$scratch/main.unit.list"
expect "a launch unit in the main %files fails" fail "package maknae:" main "$scratch/main.unit.list"
awk '{print} $0 == "%files" {print "%{_bindir}/maknae-launch"}' "$spec" >"$scratch/spec.mainbin"
spec_files "$scratch/spec.mainbin" "" >"$scratch/main.bin.list"
expect "the launch binary in the main %files fails" fail "package maknae:" main "$scratch/main.bin.list"
grep -v '^%{_bindir}/maknae-launch$' "$spec" >"$scratch/spec.nobin"
spec_files "$scratch/spec.nobin" maknae-launch >"$scratch/launch.nobin.list"
expect "a launch %files without its binary fails" fail "package maknae-launch" launch "$scratch/launch.nobin.list"
grep -v '^%{_libexecdir}/maknae/maknae-confine$' "$spec" >"$scratch/spec.noconfine"
spec_files "$scratch/spec.noconfine" maknae-launch >"$scratch/launch.noconfine.list"
expect "a launch %files without maknae-confine fails" fail "/usr/libexec/maknae/maknae-confine" launch "$scratch/launch.noconfine.list"
sed 's|^%{_libexecdir}/maknae/maknae-confine$|%{_bindir}/maknae-confine|' "$spec" >"$scratch/spec.binconfine"
spec_files "$scratch/spec.binconfine" maknae-launch >"$scratch/launch.binconfine.list"
expect "maknae-confine shipped in /usr/bin fails" fail "/usr/bin/maknae-confine" launch "$scratch/launch.binconfine.list"
grep -v '^/usr/libexec/maknae/maknae-confine$' "$scratch/deb.list" >"$scratch/deb.noconfine.list"
expect "a DEB without maknae-confine fails" fail "/usr/libexec/maknae/maknae-confine" launch "$scratch/deb.noconfine.list" deb
grep -v '^%{_unitdir}/maknae-launch@.service$' "$spec" >"$scratch/spec.nounit"
spec_files "$scratch/spec.nounit" maknae-launch >"$scratch/launch.nounit.list"
expect "a launch %files without its unit fails" fail "maknae-launch@.service" launch "$scratch/launch.nounit.list"

grep -v '^%{_userunitdir}/maknae-launch.service$' "$spec" >"$scratch/spec.nouser"
spec_files "$scratch/spec.nouser" maknae-launch >"$scratch/launch.nouser.list"
expect "a launch %files without the person's user unit fails" fail "user/maknae-launch.service" launch "$scratch/launch.nouser.list"
sed 's|^%{_userunitdir}/maknae-launch.service$|%{_unitdir}/maknae-launch.service|' "$spec" >"$scratch/spec.sysuser"
spec_files "$scratch/spec.sysuser" maknae-launch >"$scratch/launch.sysuser.list"
expect "the person's unit shipped as a system unit fails" fail "user/maknae-launch.service" launch "$scratch/launch.sysuser.list"
grep -v '^/usr/lib/systemd/user/maknae-launch.service$' "$scratch/deb.list" >"$scratch/deb.nouser.list"
expect "a DEB without the person's user unit fails" fail "user/maknae-launch.service" launch "$scratch/deb.nouser.list" deb
for l in "$scratch/launch.list" "$scratch/deb.list"; do
  grep -qx '/usr/lib/systemd/system/user@.service.d/50-maknae-launch.conf' "$l" \
    && ok "${l##*/}: ships the user managers' delegation drop-in" || bad "${l##*/}: no user@.service.d/50-maknae-launch.conf"
done
grep -qx 'User=%i' "$t/packaging/launch/deb/maknae-launch-runtime@.service" \
  && ok "the Debian runtime-folder unit runs as the helper's uid, not root" || bad "maknae-launch-runtime@.service has no User=%i"
grep -qxF 'Delegate=cpu memory pids' "$t/packaging/launch/user-delegate.conf" \
  && ok "user managers delegate cpu, memory and pids" || bad "user-delegate.conf does not delegate cpu memory pids"

grep -v '^/etc/maknae-launch/launch.yaml$' "$scratch/deb.list" >"$scratch/deb.noyaml.list"
expect "deb/launch.yaml missing from the DEB staging fails" fail "deb/launch.yaml is not in its payload" launch "$scratch/deb.noyaml.list" deb
grep -v '^/usr/lib/systemd/system/maknae-launch-runtime@.service$' "$scratch/deb.list" >"$scratch/deb.nort.list"
expect "a DEB without deb/'s unit fails, naming it" fail "maknae-launch-runtime@.service" launch "$scratch/deb.nort.list" deb
cp "$t/packaging/launch/launch.yaml" "$d/etc/maknae-launch/launch.yaml"
expect "the RPM's launch.yaml staged in the DEB fails" fail "/etc/maknae-launch/launch.yaml is not deb/launch.yaml" launch "$scratch/deb.list" deb
deb_stage; printf 'exit 1\n' >>"$d/DEBIAN/prerm"
expect "a staged prerm that differs from deb/prerm fails" fail "/DEBIAN/prerm is not deb/prerm" launch "$scratch/deb.list" deb
deb_stage; sed 's/, uidmap$//' "$d/DEBIAN/control" >"$d/DEBIAN/c" && mv "$d/DEBIAN/c" "$d/DEBIAN/control"
expect "a staged control that drops a dependency fails" fail "/DEBIAN/control is not deb/control" launch "$scratch/deb.list" deb
deb_stage
expect "a stamped control is not a difference" pass "each matching its source" launch "$scratch/deb.list" deb

printf '%s\n' '%{_unknowndir}/x' >>"$scratch/launch.macro.list"; cat "$scratch/launch.list" >>"$scratch/launch.macro.list"
expect "an unexpanded macro fails" fail "unexpanded" launch "$scratch/launch.macro.list"
: >"$scratch/empty.list"
expect "an empty shipped list fails" fail "absent or empty" launch "$scratch/empty.list"
expect "an asset directory no package owns fails" fail "no package owns" \
  package_set_check "$scratch/launch.list" "$t/packaging/rpm" "$t/packaging/launch/packaged-binaries.txt"
expect "a %files section the spec does not have fails" fail "" spec_files "$spec" maknae-nothing
for pkg in "" maknae-launch; do
  expect "shipped: ${pkg:-maknae} owns /usr/libexec/maknae" pass "dir check:" libexec_dir_check "$spec" "$pkg"
done
grep -vx '%dir %{_libexecdir}/maknae' "$spec" >"$scratch/spec.nolibexecdir"
expect "a launch %files that ships maknae-confine without owning its directory fails" fail "without owning it" \
  libexec_dir_check "$scratch/spec.nolibexecdir" maknae-launch
expect "a main %files that ships the port helper without owning its directory fails" fail "without owning it" \
  libexec_dir_check "$scratch/spec.nolibexecdir" ""
expect "a %files section the spec does not have fails the dir check" fail "no %files" libexec_dir_check "$spec" maknae-nothing

m="$t/packaging/launch/packaged-binaries.txt"
[ "$(packaged_dir "$m" maknae-confine)" = /usr/libexec/maknae ] && [ "$(packaged_dir "$m" maknae-launch)" = /usr/bin ] \
  && ok "the manifest names each binary's install directory, /usr/bin by default" || bad "packaged_dir misreads $m"
expect "a binary the manifest does not name has no directory" fail "" packaged_dir "$m" sentinel-811-absent
for line in 'maknae-confine usr/libexec/maknae' 'maknae-confine /usr/libexec/maknae extra' 'maknae-confine /usr/../etc'; do
  printf '%s\n' "$line" >"$scratch/manifest.bad"
  expect "a manifest line '$line' is refused" fail "not '<binary> [<install directory>]'" packaged_binaries "$repo" "$scratch/manifest.bad"
done

for f in "$repo"/packaging/*/*.fapolicyd.trust; do
  expect "shipped: ${f#"$repo"/} is only comments and records" pass "trust check:" trust_fragment_check "$f"
done
printf '%s\n' '# a comment' '' "/usr/bin/x 12 $(printf '%064d' 0 | tr 0 a)" >"$scratch/trust.ok"
expect "a record and a comment pass the trust check" pass "trust check:" trust_fragment_check "$scratch/trust.ok"
printf '%s\n' '/usr/bin/maknae-launch is trusted through the rpmdb backend' >"$scratch/trust.prose"
expect "an uncommented prose line in a trust fragment fails" fail "not a comment" trust_fragment_check "$scratch/trust.prose"
printf '%s\n' '/usr/bin/maknae-launch' >"$scratch/trust.bare"
expect "a bare path in a trust fragment fails" fail "not a comment" trust_fragment_check "$scratch/trust.bare"
printf '%s\n' "/usr/bin/x 12 $(printf '%063d' 0)" >"$scratch/trust.short"
expect "a record whose hash is not 64 hex digits fails" fail "not a comment" trust_fragment_check "$scratch/trust.short"

[ "$fail_n" -eq 0 ] || { echo "FAIL: packaging-sets: $fail_n case(s) failed"; exit 1; }
echo "PASS: packaging-sets: $pass_n cases"
